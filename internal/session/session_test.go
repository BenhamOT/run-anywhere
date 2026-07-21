package session

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/sandbox/sandboxtest"
)

func testSpec(t *testing.T, name string) Spec {
	t.Helper()
	return Spec{
		Name:            name,
		RepoDir:         t.TempDir(),
		AllowHosts:      []string{"api.anthropic.com"},
		AllowRegistries: true,
	}
}

func TestSpecValidate(t *testing.T) {
	bad := []Spec{
		{Name: "Work", RepoDir: "/x"},        // uppercase
		{Name: "wo rk", RepoDir: "/x"},       // space
		{Name: "-work", RepoDir: "/x"},       // leading hyphen
		{Name: "../evil", RepoDir: "/x"},     // traversal
		{Name: "work"},                       // no dir
		{Name: "w", RepoDir: "/x", ForwardPorts: []int{0}},
	}
	for _, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("Validate(%+v) accepted an invalid spec", s)
		}
	}
	ok := Spec{Name: "work-2", RepoDir: "/x", ForwardPorts: []int{8000}}
	if err := ok.Validate(); err != nil {
		t.Errorf("Validate rejected a valid spec: %v", err)
	}
}

func TestSpecDigest(t *testing.T) {
	s := testSpec(t, "work")
	base := s.Digest()
	if base != s.Digest() {
		t.Fatal("digest not deterministic")
	}

	widened := s
	widened.AllowHosts = append([]string{"evil.example"}, s.AllowHosts...)
	if widened.Digest() == base {
		t.Error("digest ignored an allowlist change")
	}

	renamed := s
	renamed.Name = "other"
	renamed.IdleSeconds = 60
	if renamed.Digest() != base {
		t.Error("digest should not cover the name or idle timeout")
	}
}

func TestSpecRenderShowsPolicy(t *testing.T) {
	s := testSpec(t, "work")
	s.SecretNames = []string{"ANTHROPIC_API_KEY"}
	s.ForwardPorts = []int{8000}
	out := s.Render()
	for _, want := range []string{"api.anthropic.com", "package registries", "ANTHROPIC_API_KEY", "8000", s.RepoDir} {
		if !strings.Contains(out, want) {
			t.Errorf("Render() missing %q:\n%s", want, out)
		}
	}
}

// startTestDaemon runs the daemon in-process against the fake backend,
// exactly as the launcher would have set it up: state written, log file
// as stdout is skipped (in-process), socket served from a temp root.
func startTestDaemon(t *testing.T, spec Spec) (root string, backend *sandboxtest.Backend) {
	t.Helper()
	// Not t.TempDir(): the test name lands in that path, and the session
	// socket must stay under the unix socket path limit (104 on darwin).
	root, err := os.MkdirTemp("", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.MkdirAll(Dir(root, spec.Name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(root, &State{Spec: spec, Created: time.Now(), Status: StatusStarting}); err != nil {
		t.Fatal(err)
	}
	// The daemon logs execs via fmt.Printf; create the log file so Logs
	// has something to read even though output goes to the test's stdout.
	os.WriteFile(LogPath(root, spec.Name), []byte("boot\n"), 0o600)

	backend = sandboxtest.New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunDaemon(ctx, root, spec.Name, backend) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("daemon did not exit on ctx cancel")
		}
	})

	// Wait for ready.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := Ping(root, spec.Name); err == nil {
			return root, backend
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited during startup: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon never became ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDaemonExecStreamsAndAppliesPolicy(t *testing.T) {
	spec := testSpec(t, "work")
	root, backend := startTestDaemon(t, spec)

	var out, errOut bytes.Buffer
	code, err := Exec(context.Background(), root, "work", "echo hi", &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	if len(backend.Created) != 1 {
		t.Fatalf("backend.Created = %d, want 1", len(backend.Created))
	}
	created := backend.Created[0]
	if created.RepoDir != spec.RepoDir {
		t.Errorf("RepoDir = %q, want %q", created.RepoDir, spec.RepoDir)
	}
	if len(created.Network.AllowHosts) != 1 || created.Network.AllowHosts[0] != "api.anthropic.com" {
		t.Errorf("AllowHosts = %v", created.Network.AllowHosts)
	}
	if len(backend.Execs) != 1 {
		t.Fatalf("Execs = %d, want 1", len(backend.Execs))
	}
	if got := backend.Execs[0]; got.Shell != "echo hi" || !got.AllowRegistries {
		t.Errorf("exec = %+v, want shell 'echo hi' with the session's AllowRegistries=true", got)
	}
}

func TestDaemonExecReportsExitCode(t *testing.T) {
	spec := testSpec(t, "fail")
	root, backend := startTestDaemon(t, spec)
	backend.ExecResults = map[string]int{"false": 3}

	code, err := Exec(context.Background(), root, "fail", "false", &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 {
		t.Fatalf("exit = %d, want 3", code)
	}
}

func TestDaemonStopTearsDown(t *testing.T) {
	spec := testSpec(t, "stopme")
	root, backend := startTestDaemon(t, spec)

	if err := Stop(context.Background(), root, "stopme"); err != nil {
		t.Fatal(err)
	}
	if backend.Closed == 0 {
		t.Error("stop did not close the sandbox instance")
	}
	if _, err := os.Stat(Dir(root, "stopme")); !os.IsNotExist(err) {
		t.Error("stop did not remove the session dir")
	}
	if _, err := Ping(root, "stopme"); err == nil {
		t.Error("daemon still answering after stop")
	}
}

func TestDaemonIdleTimeout(t *testing.T) {
	spec := testSpec(t, "idle")
	spec.IdleSeconds = 1
	root, backend := startTestDaemon(t, spec)

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(Dir(root, "idle")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle session was never reaped")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if backend.Closed == 0 {
		t.Error("idle shutdown did not close the sandbox instance")
	}
}

func TestListAndStaleSessions(t *testing.T) {
	spec := testSpec(t, "live")
	root, _ := startTestDaemon(t, spec)

	// Fake a crashed session: state dir with a dead pid.
	os.MkdirAll(Dir(root, "crashed"), 0o755)
	SaveState(root, &State{Spec: Spec{Name: "crashed", RepoDir: "/x"}, Status: StatusReady, PID: 999999999})

	infos, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 {
		t.Fatalf("List = %d sessions, want 2", len(infos))
	}
	byName := map[string]Info{}
	for _, in := range infos {
		byName[in.State.Spec.Name] = in
	}
	if byName["live"].Live != "running" {
		t.Errorf("live session state = %q, want running", byName["live"].Live)
	}
	if byName["crashed"].Live != "dead" {
		t.Errorf("crashed session state = %q, want dead", byName["crashed"].Live)
	}

	// Stop cleans the stale one up without a daemon to talk to.
	if err := Stop(context.Background(), root, "crashed"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Dir(root, "crashed")); !os.IsNotExist(err) {
		t.Error("stale session dir not removed")
	}
}

func TestResolveSecretsFromEnv(t *testing.T) {
	t.Setenv("RA_TEST_SECRET", "v")
	values, err := ResolveSecrets(nullStore{}, "app", []string{"RA_TEST_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	if values["RA_TEST_SECRET"] != "v" {
		t.Errorf("values = %v", values)
	}
	if _, err := ResolveSecrets(nullStore{}, "app", []string{"RA_TEST_MISSING"}); err == nil {
		t.Error("missing secret did not error")
	}
}

type nullStore struct{}

func (nullStore) Get(app, name string) (string, error) { return "", os.ErrNotExist }
func (nullStore) Set(app, name, value string) error    { return nil }
