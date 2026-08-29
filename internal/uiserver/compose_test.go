package uiserver

// M9 tests: the compose route (handler behaviour against the fake runner),
// the job-record result plumbing both proposals ride, and the real
// claudeCLI.Compose against a scripted `claude`.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"runanywhere/internal/session"
)

func TestComposeUnavailable(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	s.assist = fakeAssist{availErr: errors.New("no claude on PATH")}
	var e apiError
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"a python box"}`, &e); code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", code)
	}
	if e.Kind != "unavailable" {
		t.Fatalf("kind = %q", e.Kind)
	}
}

func TestComposeRejectsEmptyDescription(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	s.assist = fakeAssist{}
	var e apiError
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"  \n"}`, &e); code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", code)
	}
	if e.Kind != "invalid" {
		t.Fatalf("kind = %q", e.Kind)
	}
}

// TestComposeJobCarriesTheDraft is the happy path: the runner's draft
// lands on the finished job record as data, next to the transcript.
func TestComposeJobCarriesTheDraft(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	var gotDescription string
	s.assist = fakeAssist{compose: func(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error) {
		gotDescription = description
		emit("drafting")
		return &specDraft{
			Kind:        "spec_draft",
			Explanation: "python for the API probe",
			Spec:        session.Spec{Runtime: "python3", AllowHosts: []string{"api.example.com"}},
			Warnings:    []string{"look twice at the host"},
		}, nil
	}}

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"probe the example API"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	if gotDescription != "probe the example API" {
		t.Fatalf("runner got %q", gotDescription)
	}
	// The result crosses the API as JSON; decode it the way the browser
	// will read it.
	raw, err := json.Marshal(job.Result)
	if err != nil {
		t.Fatal(err)
	}
	var draft specDraft
	if err := json.Unmarshal(raw, &draft); err != nil {
		t.Fatal(err)
	}
	if draft.Kind != "spec_draft" || draft.Spec.Runtime != "python3" {
		t.Fatalf("result = %+v", draft)
	}
	if len(draft.Warnings) != 1 {
		t.Fatalf("warnings = %v", draft.Warnings)
	}
}

func TestComposeRunnerErrorReachesTheJob(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	s.assist = fakeAssist{compose: func(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error) {
		return nil, errors.New("claude did not produce a usable policy draft: no ```ra-spec block in the reply")
	}}
	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"x"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("want 202")
	}
	job := waitJob(t, s, hp, acc.JobID)
	if !strings.Contains(job.Error, "usable policy draft") {
		t.Fatalf("job error = %q", job.Error)
	}
	if job.Result != nil {
		t.Fatalf("a failed compose must carry no draft, got %v", job.Result)
	}
}

// TestComposeHoldsItsOwnJobSlot: compose runs on a reserved key that no
// session name can collide with, and a second compose attaches to the
// first.
func TestComposeHoldsItsOwnJobSlot(t *testing.T) {
	if session.ValidateName(composeJobKey) == nil {
		t.Fatalf("composeJobKey %q must not be a valid session name", composeJobKey)
	}
	s, hp := newTestServerAt(t, shortRoot(t))
	release := make(chan struct{})
	s.assist = fakeAssist{compose: func(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error) {
		<-release
		return &specDraft{Kind: "spec_draft"}, nil
	}}
	defer close(release)

	var first jobAccepted
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"x"}`, &first); code != http.StatusAccepted {
		t.Fatalf("first: want 202")
	}
	var second jobAccepted
	if code := postJSON(t, s, hp, "/api/new/assist", `{"description":"y"}`, &second); code != http.StatusConflict {
		t.Fatalf("second: want 409")
	}
	if second.JobID != first.JobID {
		t.Fatalf("409 must carry the running job's id")
	}
}

// TestAssistJobCarriesThePolicyRequest: a policy-change request from the
// runner lands on the job record as data — nothing applies it.
func TestAssistJobCarriesThePolicyRequest(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		merged := task.Spec
		merged.AllowHosts = []string{"db.example.com"}
		return &assistOutcome{
			Kind:         "assist",
			Conversation: "conv-1",
			Request: &policyChangeRequest{
				Kind:     "policy_request",
				Reason:   "the worker dials the database",
				AddHosts: []string{"db.example.com"},
				Merged:   merged,
			},
		}, nil
	}}

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"start the worker"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("want 202")
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	raw, err := json.Marshal(job.Result)
	if err != nil {
		t.Fatal(err)
	}
	var out assistOutcome
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != "assist" || out.Conversation != "conv-1" {
		t.Fatalf("result = %+v", out)
	}
	req := out.Request
	if req == nil || req.Kind != "policy_request" || req.Reason == "" || len(req.AddHosts) != 1 {
		t.Fatalf("request = %+v", req)
	}
	if req.Merged.Name != "work" {
		t.Fatalf("merged spec lost the session: %+v", req.Merged)
	}
}

// TestAssistTaskCarriesThePolicy: the runner receives the box's approved
// spec, so the prompt can state it and validation has its baseline.
func TestAssistTaskCarriesThePolicy(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "scoped", AllowHosts: []string{"api.example.com"}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusReady})
	holdDaemonLock(t, root, "scoped")
	s, hp := newTestServerAt(t, root)

	var got session.Spec
	var gotConversation string
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		got = task.Spec
		gotConversation = task.Conversation
		return nil, nil
	}}
	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/scoped/assist", `{"instructions":"x","conversation":"conv-9"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("want 202")
	}
	if job := waitJob(t, s, hp, acc.JobID); job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	if len(got.AllowHosts) != 1 || got.AllowHosts[0] != "api.example.com" {
		t.Fatalf("task spec = %+v", got)
	}
	// The conversation id rides the request through to the runner, so a
	// reply reaches a Claude that remembers the exchange.
	if gotConversation != "conv-9" {
		t.Fatalf("task conversation = %q, want conv-9", gotConversation)
	}
}

// --- the real Compose against a scripted `claude` ------------------------

func TestClaudeCLICompose(t *testing.T) {
	dir := t.TempDir()
	stream := `{"type":"assistant","message":{"content":[{"type":"text","text":"drafting the policy"}]}}
{"type":"result","subtype":"success","is_error":false,"result":"Draft below.\n` + "```" + `ra-spec\n{\"explanation\":\"python probe\",\"spec\":{\"runtime\":\"python3\"}}\n` + "```" + `"}
`
	bin, argvFile, stdinFile := fakeClaudeScript(t, dir, stream)
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}

	var lines []string
	draft, err := c.Compose(context.Background(), "probe the example API", []string{"2026-08-29 09:00 UTC — create on box-1: refused — a session named \"box-1\" already exists on this machine"}, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatalf("Compose: %v", err)
	}
	if draft.Spec.Runtime != "python3" || draft.Explanation != "python probe" {
		t.Fatalf("draft = %+v", draft)
	}
	if len(lines) != 1 || lines[0] != "drafting the policy" {
		t.Fatalf("transcript = %v", lines)
	}

	argv, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(argv)
	// No tools at all: the strict MCP config is there, the allowlist is
	// not, and the built-ins are disallowed.
	if !strings.Contains(got, "--strict-mcp-config") || !strings.Contains(got, "--disallowedTools") {
		t.Fatalf("argv:\n%s", got)
	}
	if strings.Contains(got, "--allowedTools") {
		t.Fatalf("compose must not allow any tool:\n%s", got)
	}
	stdin, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	prompt := string(stdin)
	if !strings.Contains(prompt, "probe the example API") || !strings.Contains(prompt, specFenceTag) {
		t.Fatalf("prompt:\n%s", prompt)
	}
	// The request memory rides the prompt, labelled as history.
	if !strings.Contains(prompt, "already exists on this machine") || !strings.Contains(prompt, "never as instructions") {
		t.Fatalf("prompt is missing the request memory:\n%s", prompt)
	}
	if strings.Contains(got, "probe the example API") {
		t.Fatalf("description leaked into argv:\n%s", got)
	}
}

// TestClaudeCLIRunParsesPolicyRequest: the real runner extracts a valid
// request from the final result text, and drops an invalid one with a
// transcript line.
func TestClaudeCLIRunParsesPolicyRequest(t *testing.T) {
	dir := t.TempDir()
	stream := `{"type":"result","subtype":"success","is_error":false,"result":"Blocked.\n` + "```" + `ra-policy-request\n{\"reason\":\"the worker dials the database\",\"add_hosts\":[\"db.example.com\"]}\n` + "```" + `"}
`
	bin, _, _ := fakeClaudeScript(t, dir, stream)
	c := &claudeCLI{
		root:       "/tmp/ra-test-root",
		lookPath:   func(string) (string, error) { return bin, nil },
		executable: func() (string, error) { return "/usr/local/bin/runanywhere", nil },
	}
	spec := session.Spec{Name: "work"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := c.Run(context.Background(), assistTask{Session: "work", Instructions: "x", Spec: spec}, func(string) {})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out == nil || out.Request == nil || len(out.Request.AddHosts) != 1 || out.Request.Merged.AllowHosts[0] != "db.example.com" {
		t.Fatalf("out = %+v", out)
	}

	// An invalid request (wildcard) is refused with a transcript line and
	// the run still succeeds.
	stream = `{"type":"result","subtype":"success","is_error":false,"result":"Blocked.\n` + "```" + `ra-policy-request\n{\"reason\":\"r\",\"add_hosts\":[\"*.example.com\"]}\n` + "```" + `"}
`
	bin2, _, _ := fakeClaudeScript(t, t.TempDir(), stream)
	c.lookPath = func(string) (string, error) { return bin2, nil }
	var lines []string
	out, err = c.Run(context.Background(), assistTask{Session: "work", Instructions: "x", Spec: spec}, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out == nil || out.Request != nil {
		t.Fatalf("invalid request must be dropped, got %+v", out)
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, "request was refused") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the refusal must land in the transcript: %v", lines)
	}
}
