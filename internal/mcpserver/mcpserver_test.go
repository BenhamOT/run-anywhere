package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/sandbox/sandboxtest"
	"runanywhere/internal/session"
)

// harness runs a Server over in-memory pipes and lets tests do JSON-RPC
// round-trips.
type harness struct {
	t   *testing.T
	in  *io.PipeWriter
	dec *json.Decoder
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		New("test", io.Discard).Serve(ctx, inR, outW)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		inW.Close()
		<-done
	})
	return &harness{t: t, in: inW, dec: json.NewDecoder(outR)}
}

func (h *harness) call(id int, method string, params any) map[string]any {
	h.t.Helper()
	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, _ := json.Marshal(msg)
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatal(err)
	}
	var resp map[string]any
	if err := h.dec.Decode(&resp); err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func resultText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", resp)
	}
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func TestInitializeAndToolsList(t *testing.T) {
	h := newHarness(t)

	resp := h.call(1, "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	res := resp["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Errorf("protocolVersion = %v", res["protocolVersion"])
	}
	if res["serverInfo"].(map[string]any)["name"] != "runanywhere" {
		t.Errorf("serverInfo = %v", res["serverInfo"])
	}

	resp = h.call(2, "tools/list", nil)
	tools := resp["result"].(map[string]any)["tools"].([]any)
	want := map[string]bool{
		"preflight": false, "sandbox_start": false, "sandbox_exec": false,
		"sandbox_logs": false, "sandbox_list": false, "sandbox_stop": false,
		"sandbox_write_file": false, "sandbox_read_file": false,
		"sandbox_list_files": false, "execute_code": false,
		"install_packages": false,
		// Editing a box that already exists, and the work running inside it.
		"preflight_update": false, "sandbox_update": false,
		"edit_process": false, "restart_process": false,
	}
	for _, tl := range tools {
		want[tl.(map[string]any)["name"].(string)] = true
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("tool %q missing from tools/list", name)
		}
	}
}

func TestPreflightReturnsSummaryAndDigest(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	dir := t.TempDir()
	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "preflight",
		"arguments": map[string]any{
			"repo_dir":    dir,
			"allow_hosts": []string{"api.anthropic.com"},
		},
	}))
	if isErr {
		t.Fatalf("preflight errored: %s", text)
	}
	for _, want := range []string{"api.anthropic.com", "sha256:", "Approval digest", dir} {
		if !strings.Contains(text, want) {
			t.Errorf("preflight result missing %q:\n%s", want, text)
		}
	}
}

func TestPreflightShowsProposedPackages(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "preflight",
		"arguments": map[string]any{
			"runtime":  "python3",
			"packages": []string{"requests", "numpy==2.1"},
		},
	}))
	if isErr {
		t.Fatalf("preflight errored: %s", text)
	}
	// Packages are a grant: the summary must name them and the digest
	// ceremony must apply even without any other grant.
	for _, want := range []string{"requests, numpy==2.1", "pip", "Approval digest", "sha256:"} {
		if !strings.Contains(text, want) {
			t.Errorf("preflight result missing %q:\n%s", want, text)
		}
	}
}

func TestPreflightRejectsUnsafePackages(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "preflight",
		"arguments": map[string]any{
			"runtime":  "python3",
			"packages": []string{"--index-url=https://evil.example"},
		},
	}))
	if !isErr || !strings.Contains(text, "invalid package") {
		t.Errorf("unsafe package accepted: %q (isError=%v)", text, isErr)
	}
}

func TestInstallPackagesNeedsRunningSession(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name":      "install_packages",
		"arguments": map[string]any{"name": "ghost", "packages": []string{"requests"}},
	}))
	if !isErr || !strings.Contains(text, "not running") {
		t.Errorf("install_packages on a dead session = %q (isError=%v)", text, isErr)
	}
}

func TestStartRejectsWrongDigest(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "sandbox_start",
		"arguments": map[string]any{
			"repo_dir": t.TempDir(),
			"approved": "sha256:not-what-the-human-saw",
		},
	}))
	if !isErr {
		t.Fatalf("start with a stale digest must fail, got: %s", text)
	}
	if !strings.Contains(text, "digest") {
		t.Errorf("error should explain the digest mismatch: %s", text)
	}
}

func TestStartAboveZeroGrantRequiresApproval(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	// A repo dir is a grant; without an approved digest, start refuses.
	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "sandbox_start",
		"arguments": map[string]any{
			"repo_dir": t.TempDir(),
		},
	}))
	if !isErr {
		t.Fatalf("start of a granting policy without approval must fail, got: %s", text)
	}
	if !strings.Contains(text, "approval") {
		t.Errorf("error should point at the approval flow: %s", text)
	}
}

// An update names an existing box, so both update tools have to say clearly
// that there isn't one rather than inventing a policy from defaults.
func TestUpdateToolsNeedAnExistingSession(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	for _, tool := range []string{"preflight_update", "sandbox_update"} {
		text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
			"name": tool,
			"arguments": map[string]any{
				"name":        "ghost",
				"allow_hosts": []string{"example.com"},
				"approved":    "sha256:whatever",
			},
		}))
		if !isErr || !strings.Contains(text, "no session named") {
			t.Errorf("%s on a session that does not exist = %q (isError=%v)", tool, text, isErr)
		}
	}

	// And with no name at all, since sandbox_start's default would silently
	// point an edit at a box called "work".
	text, isErr := resultText(t, h.call(2, "tools/call", map[string]any{
		"name":      "preflight_update",
		"arguments": map[string]any{"allow_hosts": []string{"example.com"}},
	}))
	if !isErr || !strings.Contains(text, "name is required") {
		t.Errorf("preflight_update with no name = %q (isError=%v)", text, isErr)
	}
}

// sandbox_update must never be the tool that skips the human, and unlike
// sandbox_start it has no zero-grant exemption to fall through to.
func TestUpdateAlwaysNeedsApproval(t *testing.T) {
	root := t.TempDir()
	t.Setenv("RUNANYWHERE_SESSION_ROOT", root)
	h := newHarness(t)

	// A session that exists on disk is enough: the approval gate is checked
	// before anything is booted or stopped.
	spec := session.Spec{Name: "work", ForwardPorts: []int{8080}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(session.Dir(root, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveState(root, &session.State{Spec: spec, Status: session.StatusStopped}); err != nil {
		t.Fatal(err)
	}

	// Narrowing the policy — dropping the forwarded port — is still an update
	// that needs a yes, because the box carries old state into the new policy.
	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "sandbox_update",
		"arguments": map[string]any{
			"name":          "work",
			"forward_ports": []int{},
		},
	}))
	if !isErr || !strings.Contains(text, "approval") {
		t.Errorf("an update with no approved digest = %q (isError=%v), want a refusal naming the approval flow", text, isErr)
	}

	// A digest the human never saw fails closed too.
	text, isErr = resultText(t, h.call(2, "tools/call", map[string]any{
		"name": "sandbox_update",
		"arguments": map[string]any{
			"name":          "work",
			"forward_ports": []int{},
			"approved":      "sha256:not-what-the-human-saw",
		},
	}))
	if !isErr || !strings.Contains(text, "digest") {
		t.Errorf("an update with a stale digest = %q (isError=%v)", text, isErr)
	}
}

// Only the fields sent may change: an omitted field must keep what the box
// has, or an edit revokes grants nobody was asked about.
func TestUpdateTouchesOnlyWhatItIsSent(t *testing.T) {
	root := t.TempDir()
	t.Setenv("RUNANYWHERE_SESSION_ROOT", root)
	h := newHarness(t)

	spec := session.Spec{
		Name:         "work",
		AllowHosts:   []string{"example.com"},
		ForwardPorts: []int{8080},
		SecretNames:  []string{"TOKEN"},
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(session.Dir(root, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveState(root, &session.State{Spec: spec, Status: session.StatusStopped}); err != nil {
		t.Fatal(err)
	}

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "preflight_update",
		"arguments": map[string]any{
			"name":        "work",
			"allow_hosts": []string{"example.com", "api.github.com"},
		},
	}))
	if isErr {
		t.Fatalf("preflight_update failed: %s", text)
	}
	// The host it was sent moved…
	if !strings.Contains(text, "api.github.com") {
		t.Errorf("summary does not mention the added host:\n%s", text)
	}
	// …and the grants it was not sent are still there.
	for _, keep := range []string{"TOKEN", "8080"} {
		if !strings.Contains(text, keep) {
			t.Errorf("an unmentioned grant (%s) was dropped by the update:\n%s", keep, text)
		}
	}
}

func TestPreflightZeroGrantNeedsNoDigest(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name":      "preflight",
		"arguments": map[string]any{"runtime": "python3"},
	}))
	if isErr {
		t.Fatalf("zero-grant preflight errored: %s", text)
	}
	if !strings.Contains(text, "zero-grant") || strings.Contains(text, "Approval digest") {
		t.Errorf("zero-grant preflight should skip the digest ceremony:\n%s", text)
	}
}

func TestFileToolsNeedRunningSession(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name":      "sandbox_read_file",
		"arguments": map[string]any{"name": "ghost", "path": "x.txt"},
	}))
	if !isErr || !strings.Contains(text, "not running") {
		t.Errorf("read_file on a dead session = %q (isError=%v)", text, isErr)
	}
}

func TestExecuteCodeRejectsUnknownRuntime(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name":      "execute_code",
		"arguments": map[string]any{"code": "print(1)", "runtime": "cobol74"},
	}))
	if !isErr || !strings.Contains(text, "unknown runtime") {
		t.Errorf("execute_code with a bogus runtime = %q (isError=%v)", text, isErr)
	}
}

// TestExecuteCodeRefusesNonZeroGrantSession guards execute_code's core
// contract: it auto-starts without approval only because it runs in a
// zero-grant sandbox. If a session already holds the exec-<runtime> name
// with a policy that grants something, execute_code must refuse to reuse it
// rather than silently run model code under that grant.
func TestExecuteCodeRefusesNonZeroGrantSession(t *testing.T) {
	// os.MkdirTemp, not t.TempDir: the test name would push the session's
	// unix socket path over the 104-byte limit on darwin.
	root, err := os.MkdirTemp("", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })

	// A session claiming the exec-python3 name but with a real grant
	// (registry egress) — exactly the collision execute_code must not honor.
	spec := session.Spec{Name: "exec-python3", Runtime: "python3", AllowRegistries: true}
	if spec.ZeroGrant() {
		t.Fatal("test setup is wrong: spec must not be zero-grant")
	}
	if err := os.MkdirAll(session.Dir(root, spec.Name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveState(root, &session.State{Spec: spec, Created: time.Now(), Status: session.StatusStarting}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(session.LogPath(root, spec.Name), []byte("boot\n"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- session.RunDaemon(ctx, root, spec.Name, sandboxtest.New()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("daemon did not exit on ctx cancel")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := session.Ping(root, spec.Name); err == nil {
			break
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

	_, err = executeCode(ctx, root, "python3", "print(1)", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "not zero-grant") {
		t.Fatalf("execute_code reused a granted session; want a zero-grant refusal, got: %v", err)
	}
}

func TestListEmptyAndUnknownTool(t *testing.T) {
	t.Setenv("RUNANYWHERE_SESSION_ROOT", t.TempDir())
	h := newHarness(t)

	text, isErr := resultText(t, h.call(1, "tools/call", map[string]any{
		"name": "sandbox_list", "arguments": map[string]any{},
	}))
	if isErr || !strings.Contains(text, "No sandbox sessions") {
		t.Errorf("sandbox_list = %q (isError=%v)", text, isErr)
	}

	resp := h.call(2, "tools/call", map[string]any{"name": "nope", "arguments": map[string]any{}})
	if resp["error"] == nil {
		t.Errorf("unknown tool should be a protocol error, got %v", resp)
	}
}

func TestNotificationsGetNoReply(t *testing.T) {
	h := newHarness(t)
	// A notification (no id) must produce no response; the next real
	// request's reply must be the next thing on the wire.
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	resp := h.call(7, "ping", nil)
	if fmt.Sprint(resp["id"]) != "7" {
		t.Errorf("expected reply to ping (id 7), got %v", resp)
	}
}
