//go:build integration

package integration

// The godog runner for the shared scenario suite. Every step drives a real
// surface: the UI server's HTTP API behind its own CSRF gate (token header,
// exact Content-Type, exact Origin), or the CLI for `sandbox process edit`,
// the one verb the UI does not expose. The harness mirrors the Behave
// scaffold's environment.py: one `runanywhere ui` process for the whole
// run, an isolated session root, and best-effort destruction of whatever
// the run created.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cucumber/godog"
)

// featuresDir is the shared feature source. The Behave scaffold owns the
// file; this suite reads the same one so the two runners cannot drift.
// RA_IT_FEATURES overrides it.
const featuresDir = "../behave/features"

// createTimeout bounds the create job: the first boot on a machine
// downloads a base image. RA_IT_TIMEOUT (seconds) overrides it.
const defaultCreateTimeout = 15 * time.Minute

var urlRE = regexp.MustCompile(`http://(127\.0\.0\.1:\d+)/o/[0-9a-f]+`)

// harness is the run-wide state. One instance serves every scenario, on
// purpose: the feature file is a single journey (create, update, destroy),
// so the session it creates must survive scenario boundaries.
type harness struct {
	bin     string
	root    string
	env     []string
	ui      *exec.Cmd
	base    string
	token   string
	client  *http.Client
	timeout time.Duration

	created []string // session names to destroy in teardown

	// Per-journey state the steps hand each other.
	draft   map[string]any
	process map[string]any
	job     string
}

func findBinary() (string, error) {
	if explicit := os.Getenv("RUNANYWHERE_BIN"); explicit != "" {
		return explicit, nil
	}
	// The repository root's build output, when the tests run in-tree.
	if abs, err := filepath.Abs("../../../runanywhere"); err == nil {
		if fi, statErr := os.Stat(abs); statErr == nil && fi.Mode()&0o111 != 0 {
			return abs, nil
		}
	}
	if found, err := exec.LookPath("runanywhere"); err == nil {
		return found, nil
	}
	return "", fmt.Errorf("no runanywhere binary: set RUNANYWHERE_BIN, or build one with ./scripts/build.sh")
}

func newHarness() (*harness, error) {
	bin, err := findBinary()
	if err != nil {
		return nil, err
	}
	// Keep the root short: session sockets live under it, and a unix
	// socket path has a hard length limit.
	root, err := os.MkdirTemp("", "ra-it-")
	if err != nil {
		return nil, err
	}
	h := &harness{
		bin:  bin,
		root: root,
		env:  append(os.Environ(), "RUNANYWHERE_SESSION_ROOT="+root),
		// Loopback only; never route these requests through a proxy an
		// environment variable may configure.
		client:  &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}},
		timeout: defaultCreateTimeout,
	}
	if secs := os.Getenv("RA_IT_TIMEOUT"); secs != "" {
		if n, convErr := strconv.Atoi(secs); convErr == nil && n > 0 {
			h.timeout = time.Duration(n) * time.Second
		}
	}
	if err := h.startUI(); err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	return h, nil
}

// startUI runs `runanywhere ui`, parses the printed single-use URL for the
// API base, and reads the bearer token from <root>/.ui-token — the harness
// runs as the same uid, which is the documented boundary.
func (h *harness) startUI() error {
	h.ui = exec.Command(h.bin, "ui")
	h.ui.Env = h.env
	stdout, err := h.ui.StdoutPipe()
	if err != nil {
		return err
	}
	h.ui.Stderr = h.ui.Stdout
	if err := h.ui.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(stdout)
	deadline := time.Now().Add(15 * time.Second)
	var seen []string
	for h.base == "" && time.Now().Before(deadline) && sc.Scan() {
		line := sc.Text()
		seen = append(seen, line)
		if m := urlRE.FindStringSubmatch(line); m != nil {
			h.base = "http://" + m[1]
		}
	}
	if h.base == "" {
		h.ui.Process.Kill()
		return fmt.Errorf("the UI server printed no URL:\n%s", strings.Join(seen, "\n"))
	}
	// Keep draining stdout so the server never blocks on a full pipe.
	go func() {
		for sc.Scan() {
		}
	}()

	tokenPath := filepath.Join(h.root, ".ui-token")
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, readErr := os.ReadFile(tokenPath)
		if readErr == nil {
			h.token = strings.TrimSpace(string(b))
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.ui.Process.Kill()
	return fmt.Errorf("no token file at %s", tokenPath)
}

func (h *harness) teardown() {
	// Destroy what the run created, through the same gate a human passes:
	// the typed name plus the current digest. Best-effort.
	for _, name := range h.created {
		status, policy, err := h.api("GET", "/api/sessions/"+name+"/policy", nil)
		if err != nil || status != 200 {
			continue
		}
		status, acc, err := h.api("POST", "/api/sessions/"+name+"/destroy", map[string]any{
			"confirm_name": name,
			"digest":       policy["digest"],
		})
		if err == nil && (status == 202 || status == 409) {
			if id, ok := acc["job_id"].(string); ok {
				h.waitJob(id, 5*time.Minute)
			}
		}
	}
	if h.ui != nil && h.ui.Process != nil {
		h.ui.Process.Kill()
		h.ui.Wait()
	}
	os.RemoveAll(h.root)
}

// api makes one request against the UI server and decodes the JSON answer
// into a map. POSTs carry the exact Content-Type and Origin the CSRF gate
// demands.
func (h *harness) api(method, path string, body map[string]any) (int, map[string]any, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-RunAnywhere-Token", h.token)
	req.Header.Set("Origin", h.base)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	decoded := map[string]any{}
	if len(raw) > 0 {
		// A uniform 404 rejection has an empty body; that is not an error.
		json.Unmarshal(raw, &decoded)
	}
	return resp.StatusCode, decoded, nil
}

// waitJob polls a job until it finishes and returns its final record.
func (h *harness) waitJob(id string, timeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(timeout)
	for {
		status, job, err := h.api("GET", "/api/jobs/"+id, nil)
		if err != nil {
			return nil, err
		}
		if status != 200 {
			return nil, fmt.Errorf("job %s: HTTP %d", id, status)
		}
		if done, _ := job["done"].(bool); done {
			return job, nil
		}
		if time.Now().After(deadline) {
			note, _ := job["note"].(string)
			return nil, fmt.Errorf("job %s still running after %s (note: %s)", id, timeout, note)
		}
		time.Sleep(time.Second)
	}
}

func (h *harness) jobMustSucceed(timeout time.Duration) error {
	if h.job == "" {
		return fmt.Errorf("no job was started")
	}
	job, err := h.waitJob(h.job, timeout)
	if err != nil {
		return err
	}
	if errText, _ := job["error"].(string); errText != "" {
		lines, _ := job["transcript"].([]any)
		var b strings.Builder
		for _, l := range lines {
			if s, ok := l.(string); ok {
				b.WriteString(s + "\n")
			}
		}
		return fmt.Errorf("job failed: %s\n%s", errText, b.String())
	}
	return nil
}

// sessionState fetches one session's view and returns its state object.
func (h *harness) sessionState(name string) (map[string]any, error) {
	status, view, err := h.api("GET", "/api/sessions/"+name, nil)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("GET session %s: HTTP %d — %v", name, status, view)
	}
	state, _ := view["state"].(map[string]any)
	if state == nil {
		return nil, fmt.Errorf("session %s has no state in its view", name)
	}
	return state, nil
}

func (h *harness) recordedProcess(name, proc string) (map[string]any, error) {
	state, err := h.sessionState(name)
	if err != nil {
		return nil, err
	}
	procs, _ := state["processes"].([]any)
	for _, p := range procs {
		rec, ok := p.(map[string]any)
		if ok && rec["name"] == proc {
			return rec, nil
		}
	}
	return nil, fmt.Errorf("no process %q recorded on %s (have: %v)", proc, name, procs)
}

// --- the steps -----------------------------------------------------------

func (h *harness) stepDraft(name, runtime string, port int) error {
	h.draft = map[string]any{
		"name":          name,
		"runtime":       runtime,
		"forward_ports": []int{port},
	}
	h.process = nil
	return nil
}

func (h *harness) stepDraftProcess(proc, command string, port int) error {
	h.process = map[string]any{"name": proc, "command": command, "ready_port": port}
	return nil
}

func (h *harness) stepCreate() error {
	status, plan, err := h.api("POST", "/api/new/preview", map[string]any{"spec": h.draft})
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("preview: HTTP %d — %v", status, plan)
	}
	body := map[string]any{"spec": h.draft, "digest": plan["digest"]}
	if h.process != nil {
		body["process"] = h.process
	}
	status, acc, err := h.api("POST", "/api/new/create", body)
	if err != nil {
		return err
	}
	if status != 202 {
		return fmt.Errorf("create: HTTP %d — %v", status, acc)
	}
	h.created = append(h.created, h.draft["name"].(string))
	h.job, _ = acc["job_id"].(string)
	return nil
}

func (h *harness) stepCreateDone() error { return h.jobMustSucceed(h.timeout) }

func (h *harness) stepProcessRecorded(name, proc string) error {
	_, err := h.recordedProcess(name, proc)
	return err
}

func (h *harness) stepProcessCommand(name, command, proc string) error {
	rec, err := h.recordedProcess(name, proc)
	if err != nil {
		return err
	}
	if rec["command"] != command {
		return fmt.Errorf("recorded command: %v, want %q", rec["command"], command)
	}
	return nil
}

func (h *harness) stepPortAnswers(port int, name string) error {
	state, err := h.sessionState(name)
	if err != nil {
		return err
	}
	forwards, _ := state["forwards"].(map[string]any)
	host, _ := forwards[strconv.Itoa(port)].(string)
	if host == "" {
		return fmt.Errorf("guest port %d is not forwarded (forwards: %v)", port, forwards)
	}
	deadline := time.Now().Add(60 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := h.client.Get("http://" + host + "/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
			last = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else {
			last = err
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("nothing answered on http://%s/ — last error: %v", host, last)
}

func (h *harness) stepEditProcess(proc, name, command string) error {
	// The feature file's commands carry no quoting, so a whitespace split
	// is the honest argv. A future command that needs quotes belongs in a
	// richer step, not a shell.
	argv := append([]string{"sandbox", "process", "edit", name, proc, "--"}, strings.Fields(command)...)
	cmd := exec.Command(h.bin, argv...)
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("process edit failed: %v\n%s", err, out)
	}
	return nil
}

func (h *harness) stepRestart(proc, name string) error {
	status, acc, err := h.api("POST", "/api/sessions/"+name+"/processes/"+proc+"/restart", map[string]any{})
	if err != nil {
		return err
	}
	if status != 202 {
		return fmt.Errorf("restart: HTTP %d — %v", status, acc)
	}
	h.job, _ = acc["job_id"].(string)
	return nil
}

func (h *harness) stepRestartDone() error { return h.jobMustSucceed(5 * time.Minute) }

func (h *harness) stepDestroy(name string) error {
	status, policy, err := h.api("GET", "/api/sessions/"+name+"/policy", nil)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("policy: HTTP %d", status)
	}
	status, acc, err := h.api("POST", "/api/sessions/"+name+"/destroy", map[string]any{
		"confirm_name": name,
		"digest":       policy["digest"],
	})
	if err != nil {
		return err
	}
	if status != 202 {
		return fmt.Errorf("destroy: HTTP %d — %v", status, acc)
	}
	h.job, _ = acc["job_id"].(string)
	return nil
}

func (h *harness) stepDestroyDone() error {
	if err := h.jobMustSucceed(5 * time.Minute); err != nil {
		return err
	}
	h.created = nil
	return nil
}

func (h *harness) stepGone(name string) error {
	status, _, err := h.api("GET", "/api/sessions/"+name, nil)
	if err != nil {
		return err
	}
	if status != 404 {
		return fmt.Errorf("session still answers: HTTP %d", status)
	}
	return nil
}

func (h *harness) initializeScenario(sc *godog.ScenarioContext) {
	sc.Step(`^a draft policy named "([^"]*)" with runtime "([^"]*)" and forwarded port (\d+)$`, h.stepDraft)
	sc.Step(`^the draft has a process "([^"]*)" that runs "([^"]*)" with ready port (\d+)$`, h.stepDraftProcess)
	sc.Step(`^I preview the draft and create the sandbox with the digest the preview showed$`, h.stepCreate)
	sc.Step(`^the create job succeeds$`, h.stepCreateDone)
	sc.Step(`^the session "([^"]*)" records the process "([^"]*)"$`, h.stepProcessRecorded)
	sc.Step(`^the session "([^"]*)" records the command "([^"]*)" for process "([^"]*)"$`, h.stepProcessCommand)
	sc.Step(`^guest port (\d+) of "([^"]*)" answers HTTP from this machine$`, h.stepPortAnswers)
	sc.Step(`^I edit the process "([^"]*)" on "([^"]*)" to run "([^"]*)"$`, h.stepEditProcess)
	sc.Step(`^I restart the process "([^"]*)" on "([^"]*)" through the UI$`, h.stepRestart)
	sc.Step(`^the process restart job succeeds$`, h.stepRestartDone)
	sc.Step(`^I destroy the session "([^"]*)" through the UI$`, h.stepDestroy)
	sc.Step(`^the destroy job succeeds$`, h.stepDestroyDone)
	sc.Step(`^the session "([^"]*)" is gone$`, h.stepGone)
}

func TestFeatures(t *testing.T) {
	h, err := newHarness()
	if err != nil {
		t.Fatal(err)
	}
	defer h.teardown()

	features := featuresDir
	if override := os.Getenv("RA_IT_FEATURES"); override != "" {
		features = override
	}
	suite := godog.TestSuite{
		// One shared harness across scenarios, on purpose: the feature is a
		// single journey, and the box the first scenario creates is the one
		// the later scenarios update and destroy.
		ScenarioInitializer: h.initializeScenario,
		Options: &godog.Options{
			Format:      "pretty",
			Paths:       []string{features},
			Strict:      true,
			Concurrency: 1,
			TestingT:    t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("the scenario suite failed")
	}
}
