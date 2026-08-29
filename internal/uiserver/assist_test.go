package uiserver

// M6 tests: the assist route (handler behaviour against a fake runner),
// the stream-json transcript parser, and the real claudeCLI runner driven
// by a scripted fake `claude` binary — no model run, no network.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/session"
)

// fakeAssist is the handler-test runner: availability and behaviour are
// whatever the test says they are.
type fakeAssist struct {
	availErr error
	run      func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error)
	compose  func(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error)
}

func (f fakeAssist) Available() error { return f.availErr }
func (f fakeAssist) Run(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
	if f.run == nil {
		return nil, nil
	}
	return f.run(ctx, task, emit)
}
func (f fakeAssist) Compose(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error) {
	if f.compose == nil {
		return nil, errors.New("this fake has no compose")
	}
	return f.compose(ctx, description, activity, emit)
}

// runningSession writes a session fixture whose Live is "running": state
// ready plus the daemon lock held.
func runningSession(t *testing.T, root, name string) {
	t.Helper()
	spec := session.Spec{Name: name}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusReady, Created: time.Now()})
	holdDaemonLock(t, root, name)
}

func TestAssistUnavailable(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{availErr: errors.New("no claude on PATH")}

	var e apiError
	code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"start the server"}`, &e)
	if code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", code)
	}
	if e.Kind != "unavailable" || !strings.Contains(e.Error, "no claude on PATH") {
		t.Fatalf("error = %+v", e)
	}
}

func TestAssistRejectsEmptyInstructions(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{}

	var e apiError
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"  \n"}`, &e); code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", code)
	}
	if e.Kind != "invalid" {
		t.Fatalf("kind = %q, want invalid", e.Kind)
	}
}

func TestAssistNeedsARunningBox(t *testing.T) {
	root := shortRoot(t)
	// State on disk, no daemon lock: Live is "stopped" (persist) or "dead".
	spec := session.Spec{Name: "parked", Persist: true}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{}

	var e apiError
	if code := postJSON(t, s, hp, "/api/sessions/parked/assist", `{"instructions":"start it"}`, &e); code != http.StatusConflict {
		t.Fatalf("code = %d, want 409", code)
	}
	if e.Kind != "not_running" {
		t.Fatalf("kind = %q, want not_running", e.Kind)
	}
}

func TestAssistUnknownSessionIs404(t *testing.T) {
	root := shortRoot(t)
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{}
	var e apiError
	if code := postJSON(t, s, hp, "/api/sessions/ghost/assist", `{"instructions":"x"}`, &e); code != http.StatusNotFound {
		t.Fatalf("code = %d, want 404", code)
	}
}

// TestAssistJobStreamsTranscript is the happy path: 202, the transcript
// grows while the job runs, and the finished job carries every line plus
// the instructions the runner really received.
func TestAssistJobStreamsTranscript(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)

	var gotName, gotInstructions string
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		gotName, gotInstructions = task.Session, task.Instructions
		emit("checking the box")
		emit("→ start_process {\"name\":\"web\"}")
		return nil, nil
	}}

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"run the web server"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	if gotName != "work" || gotInstructions != "run the web server" {
		t.Fatalf("runner got (%q, %q)", gotName, gotInstructions)
	}
	want := []string{"checking the box", "→ start_process {\"name\":\"web\"}"}
	if len(job.Transcript) != len(want) {
		t.Fatalf("transcript = %v", job.Transcript)
	}
	for i := range want {
		if job.Transcript[i] != want[i] {
			t.Fatalf("transcript[%d] = %q, want %q", i, job.Transcript[i], want[i])
		}
	}
}

func TestAssistRunnerErrorReachesTheJob(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		emit("one line before the failure")
		return nil, errors.New("the policy denies host example.com")
	}}

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"x"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if !strings.Contains(job.Error, "denies host") {
		t.Fatalf("job error = %q", job.Error)
	}
	if len(job.Transcript) != 1 {
		t.Fatalf("transcript survives a failure; got %v", job.Transcript)
	}
}

// TestAssistHoldsTheSessionJobSlot: assist and a lifecycle verb cannot run
// at the same time on one box — the second request attaches to the first.
func TestAssistHoldsTheSessionJobSlot(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	release := make(chan struct{})
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		<-release
		return nil, nil
	}}
	defer close(release)

	var first jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"x"}`, &first); code != http.StatusAccepted {
		t.Fatalf("first: want 202")
	}
	var second struct {
		JobID string `json:"job_id"`
	}
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"y"}`, &second); code != http.StatusConflict {
		t.Fatalf("second: want 409")
	}
	if second.JobID != first.JobID {
		t.Fatalf("409 must carry the running job's id")
	}
}

// TestTranscriptCap: the transcript drops its oldest lines past the cap and
// says so, so a chatty run cannot grow the job record without bound.
func TestTranscriptCap(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		for i := 0; i < transcriptMaxLines+10; i++ {
			emit(fmt.Sprintf("line %d", i))
		}
		return nil, nil
	}}
	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"x"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("want 202")
	}
	job := waitJob(t, s, hp, acc.JobID)
	if len(job.Transcript) != transcriptMaxLines || !job.TranscriptTruncated {
		t.Fatalf("len = %d truncated = %v", len(job.Transcript), job.TranscriptTruncated)
	}
	if job.Transcript[len(job.Transcript)-1] != fmt.Sprintf("line %d", transcriptMaxLines+9) {
		t.Fatalf("the newest line must survive; got %q", job.Transcript[len(job.Transcript)-1])
	}
}

// --- the stream-json parser -------------------------------------------

func TestTranscriptLines(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "assistant text",
			in:   `{"type":"assistant","message":{"content":[{"type":"text","text":"Starting the server now."}]}}`,
			want: []string{"Starting the server now."},
		},
		{
			name: "tool use strips the mcp prefix",
			in:   `{"type":"assistant","message":{"content":[{"type":"tool_use","name":"mcp__runanywhere__start_process","input":{"name":"web"}}]}}`,
			want: []string{`→ start_process {"name":"web"}`},
		},
		{
			name: "system events are silent",
			in:   `{"type":"system","subtype":"init"}`,
			want: nil,
		},
		{
			name: "not JSON is silent",
			in:   `plain text noise`,
			want: nil,
		},
	}
	for _, tc := range cases {
		lines, res := transcriptLines([]byte(tc.in))
		if res != nil {
			t.Fatalf("%s: unexpected result event", tc.name)
		}
		if len(lines) != len(tc.want) {
			t.Fatalf("%s: lines = %v, want %v", tc.name, lines, tc.want)
		}
		for i := range tc.want {
			if lines[i] != tc.want[i] {
				t.Fatalf("%s: lines[%d] = %q, want %q", tc.name, i, lines[i], tc.want[i])
			}
		}
	}

	_, res := transcriptLines([]byte(`{"type":"result","subtype":"success","is_error":false,"result":"done"}`))
	if res == nil || res.IsError || res.Result != "done" {
		t.Fatalf("result event: %+v", res)
	}
}

// TestAssistAllowlistIsMCPOnly guards the tool surface: every allowed tool
// is a runanywhere MCP tool, and no policy-composing or lifecycle tool is
// on the list. The allowlist is legibility, not the boundary — but a
// built-in host tool here would be a real hole, not a legibility problem.
func TestAssistAllowlistIsMCPOnly(t *testing.T) {
	banned := []string{
		"preflight", "sandbox_start", "sandbox_update", "preflight_update",
		"install_packages", "request_approval", "approval_status",
		"sandbox_destroy", "sandbox_stop", "sandbox_pause", "sandbox_resume",
		"execute_code", "sandbox_write_file",
	}
	for _, tool := range assistAllowedTools {
		if !strings.HasPrefix(tool, "mcp__runanywhere__") {
			t.Fatalf("allowlist carries a non-MCP tool: %s", tool)
		}
		short := strings.TrimPrefix(tool, "mcp__runanywhere__")
		for _, b := range banned {
			if short == b {
				t.Fatalf("allowlist carries a banned tool: %s", tool)
			}
		}
	}
	for _, host := range []string{"Bash", "Read", "Write", "Edit"} {
		found := false
		for _, d := range assistDisallowedTools {
			if d == host {
				found = true
			}
		}
		if !found {
			t.Fatalf("built-in host tool %s must be disallowed", host)
		}
	}
}

// --- the real runner against a scripted `claude` ------------------------

// fakeClaudeScript writes an executable that stands in for the claude CLI:
// it records its argv and stdin, then prints the given stream-json lines.
func fakeClaudeScript(t *testing.T, dir, streamLines string) (bin, argvFile, stdinFile string) {
	t.Helper()
	argvFile = filepath.Join(dir, "argv")
	stdinFile = filepath.Join(dir, "stdin")
	bin = filepath.Join(dir, "claude-fake")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > " + argvFile + "\n" +
		"cat > " + stdinFile + "\n" +
		"cat <<'EOF'\n" + streamLines + "EOF\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argvFile, stdinFile
}

func TestClaudeCLIRun(t *testing.T) {
	dir := t.TempDir()
	stream := `{"type":"assistant","message":{"content":[{"type":"text","text":"working"}]}}
{"type":"result","subtype":"success","is_error":false,"result":"done","session_id":"conv-1"}
`
	bin, argvFile, stdinFile := fakeClaudeScript(t, dir, stream)
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}

	var lines []string
	out, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "start the dev server"}, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out == nil || out.Request != nil {
		t.Fatalf("no policy request was emitted, got %+v", out)
	}
	// The CLI's session id comes back as the conversation a reply can
	// continue, and the runner remembers it.
	if out.Conversation != "conv-1" {
		t.Fatalf("conversation = %q, want conv-1", out.Conversation)
	}
	if _, err := c.lookupConversation("conv-1", "work"); err != nil {
		t.Fatalf("the conversation was not registered: %v", err)
	}
	if len(lines) != 1 || lines[0] != "working" {
		t.Fatalf("transcript = %v", lines)
	}

	argv, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(argv)
	for _, want := range []string{
		"--print", "--output-format", "stream-json", "--verbose",
		"--strict-mcp-config", "--allowedTools", "--disallowedTools",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("argv missing %q:\n%s", want, got)
		}
	}
	if !strings.Contains(got, strings.Join(assistAllowedTools, ",")) {
		t.Fatalf("argv missing the tool allowlist:\n%s", got)
	}

	stdin, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	prompt := string(stdin)
	if !strings.Contains(prompt, `"work"`) || !strings.Contains(prompt, "start the dev server") {
		t.Fatalf("prompt missing the session or the instructions:\n%s", prompt)
	}
	// The instructions travel on stdin, never argv.
	if strings.Contains(got, "start the dev server") {
		t.Fatalf("instructions leaked into argv:\n%s", got)
	}
}

// TestClaudeCLIRunResume: a follow-up message resumes the CLI conversation
// — same working directory (the CLI keys stored conversations by cwd),
// --resume with the id the last run returned, and the fresh id the CLI
// mints replaces the spent one. A conversation another box owns, or one
// that has ended, is refused before the CLI runs.
func TestClaudeCLIRunResume(t *testing.T) {
	dir := t.TempDir()
	stream := `{"type":"result","subtype":"success","is_error":false,"result":"done","session_id":"conv-1"}
`
	bin, argvFile, _ := fakeClaudeScript(t, dir, stream)
	// The script records its cwd next to its argv, so the test can prove
	// the resumed run went back to the conversation's directory.
	pwdFile := filepath.Join(dir, "pwd")
	script, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, append([]byte("#!/bin/sh\npwd >> "+pwdFile+"\n"), script[len("#!/bin/sh\n"):]...), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}

	out, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "start it"}, func(string) {})
	if err != nil || out.Conversation != "conv-1" {
		t.Fatalf("first run: out=%+v err=%v", out, err)
	}

	// Another session must not be able to continue this conversation.
	if _, err := c.Run(context.Background(), assistTask{Session: "other", Instructions: "y", Conversation: "conv-1"}, func(string) {}); err == nil ||
		!strings.Contains(err.Error(), "another session") {
		t.Fatalf("cross-session resume: err = %v", err)
	}

	// The reply: --resume rides argv, and the run reuses the first turn's
	// working directory.
	stream2 := `{"type":"result","subtype":"success","is_error":false,"result":"done again","session_id":"conv-2"}
`
	bin2, argvFile2, stdinFile2 := fakeClaudeScript(t, t.TempDir(), stream2)
	script2, err := os.ReadFile(bin2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin2, append([]byte("#!/bin/sh\npwd >> "+pwdFile+"\n"), script2[len("#!/bin/sh\n"):]...), 0o755); err != nil {
		t.Fatal(err)
	}
	c.lookPath = func(string) (string, error) { return bin2, nil }
	out, err = c.Run(context.Background(), assistTask{Session: "work", Instructions: "now check the log", Conversation: "conv-1"}, func(string) {})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if out.Conversation != "conv-2" {
		t.Fatalf("resume conversation = %q, want conv-2", out.Conversation)
	}
	argv2, err := os.ReadFile(argvFile2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(argv2), "--resume\nconv-1") {
		t.Fatalf("argv missing --resume conv-1:\n%s", argv2)
	}
	// The reply goes on stdin, and it is the short continuation framing,
	// not the whole first-turn prompt again.
	stdin2, err := os.ReadFile(stdinFile2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stdin2), "now check the log") || strings.Contains(string(stdin2), "Operator instructions:") {
		t.Fatalf("continuation prompt:\n%s", stdin2)
	}
	pwds, err := os.ReadFile(pwdFile)
	if err != nil {
		t.Fatal(err)
	}
	runs := strings.Fields(string(pwds))
	if len(runs) < 2 || runs[0] != runs[len(runs)-1] {
		t.Fatalf("the resume must run in the first turn's directory: %v", runs)
	}
	_ = argvFile

	// The spent id is gone; the fresh one continues.
	if _, err := c.lookupConversation("conv-1", "work"); err == nil {
		t.Fatal("the spent conversation id must not stay registered")
	}
	if _, err := c.lookupConversation("conv-2", "work"); err != nil {
		t.Fatalf("the fresh conversation id must be registered: %v", err)
	}

	// An id nothing remembers is refused with the words the pane can show.
	if _, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "z", Conversation: "conv-gone"}, func(string) {}); err == nil ||
		!strings.Contains(err.Error(), "has ended") {
		t.Fatalf("expired conversation: err = %v", err)
	}
}

func TestClaudeCLIRunErrorResult(t *testing.T) {
	dir := t.TempDir()
	stream := `{"type":"result","subtype":"error_during_execution","is_error":true,"result":"the box refused the exec"}
`
	bin, _, _ := fakeClaudeScript(t, dir, stream)
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}
	_, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "x"}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "the box refused the exec") {
		t.Fatalf("err = %v", err)
	}
}

func TestClaudeCLIRunNoResultEvent(t *testing.T) {
	dir := t.TempDir()
	bin, _, _ := fakeClaudeScript(t, dir, "not stream json at all\n")
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}
	_, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "x"}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "no result event") {
		t.Fatalf("err = %v", err)
	}
}

func TestClaudeCLIAvailable(t *testing.T) {
	c := &claudeCLI{
		lookPath: func(string) (string, error) { return "", errors.New("not found") },
	}
	if err := c.Available(); err == nil || !strings.Contains(err.Error(), "not on PATH") {
		t.Fatalf("Available = %v", err)
	}
	c.lookPath = func(string) (string, error) { return "/somewhere/claude", nil }
	if err := c.Available(); err != nil {
		t.Fatalf("Available = %v, want nil", err)
	}
}

// TestMetaReportsAssist: feature detection rides /api/meta, from the
// runner's own availability check.
func TestMetaReportsAssist(t *testing.T) {
	root := shortRoot(t)
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{availErr: errors.New("no CLI here")}
	var meta struct {
		Assist assistMeta `json:"assist"`
	}
	if code := getJSON(t, s, hp, "/api/meta", &meta); code != http.StatusOK {
		t.Fatalf("meta: %d", code)
	}
	if meta.Assist.Available || meta.Assist.Reason != "no CLI here" {
		t.Fatalf("assist = %+v", meta.Assist)
	}

	s.assist = fakeAssist{}
	if code := getJSON(t, s, hp, "/api/meta", &meta); code != http.StatusOK {
		t.Fatalf("meta: %d", code)
	}
	if !meta.Assist.Available {
		t.Fatalf("assist = %+v, want available", meta.Assist)
	}
}
