package uiserver

// M2 tests: the disk-only read routes. Fixtures are built in Go via
// session.SaveState — not JSON files — so a Spec field rename breaks these
// tests loudly instead of silently fixturing a stale shape.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"runanywhere/internal/approval"
	"runanywhere/internal/session"
)

// shortRoot returns a session root short enough for a unix socket path to
// fit under it (~104 bytes on darwin); t.TempDir() paths are too long once
// the test name is in them.
func shortRoot(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "ra-ui-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	return root
}

// saveSession writes a state fixture the way the launcher would.
func saveSession(t *testing.T, root string, st *session.State) {
	t.Helper()
	if err := os.MkdirAll(session.Dir(root, st.Spec.Name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveState(root, st); err != nil {
		t.Fatal(err)
	}
}

// holdDaemonLock takes the session's daemon.lock the way a live daemon
// does. flock is per open-file-description, so a second open in this same
// process genuinely conflicts — no subprocess needed.
func holdDaemonLock(t *testing.T, root, name string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(session.Dir(root, name), "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
}

func newTestServerAt(t *testing.T, root string) (*Server, string) {
	t.Helper()
	s, err := New("test", io.Discard, Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	const hostPort = "127.0.0.1:34567"
	s.setHostPort(hostPort)
	return s, hostPort
}

func getJSON(t *testing.T, s *Server, hostPort, path string, into any) int {
	t.Helper()
	w := do(s, get(s, hostPort, path))
	if into != nil && w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatalf("GET %s: bad JSON (%v): %s", path, err, w.Body.String())
		}
	}
	return w.Code
}

// TestDiskRoutesNeverDial is the idle-timer contract as a test: a real
// unix listener sits where the session's daemon socket would be, and every
// disk route is hammered 50× — zero connections may arrive. A UI that
// polls these routes must be invisible to the daemon.
func TestDiskRoutesNeverDial(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "work", AllowHosts: []string{"example.com"}, Persist: true}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusReady, Created: time.Now()})
	holdDaemonLock(t, root, "work")

	ln, err := net.Listen("unix", session.SocketPath(root, "work"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dials atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()

	s, hp := newTestServerAt(t, root)
	paths := []string{
		"/api/meta",
		"/api/sessions",
		"/api/sessions/work",
		"/api/sessions/work/policy",
		"/api/sessions/work/logs?n=50",
	}
	for i := 0; i < 50; i++ {
		for _, p := range paths {
			do(s, get(s, hp, p))
		}
	}
	// Give a stray async dial a moment to land before declaring victory.
	time.Sleep(50 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("disk routes dialed the daemon socket %d time(s) — the disk-only contract is broken", n)
	}
}

// TestPolicyViewIsVerbatim: the policy pane's summary is Spec.Render()
// byte-for-byte. A re-worded summary would be a second source of truth for
// the approval screen.
func TestPolicyViewIsVerbatim(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{
		Name:            "work",
		Runtime:         "python3",
		Packages:        []string{"requests"},
		AllowHosts:      []string{"api.anthropic.com"},
		AllowRegistries: true,
		Persist:         true,
		ForwardPorts:    []int{8000},
		SecretNames:     []string{"ANTHROPIC_API_KEY"},
		SetEnv:          map[string]string{"MODE": "test"},
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})

	s, hp := newTestServerAt(t, root)
	var view policyView
	if code := getJSON(t, s, hp, "/api/sessions/work/policy", &view); code != http.StatusOK {
		t.Fatalf("policy: %d", code)
	}
	if view.Summary != spec.Render() {
		t.Errorf("summary is not Render() verbatim:\n--- got ---\n%s\n--- want ---\n%s", view.Summary, spec.Render())
	}
	if view.Digest != spec.Digest() {
		t.Errorf("digest = %s, want %s", view.Digest, spec.Digest())
	}
	if want := approval.Make(spec).StartCommand; view.CloneCommand != want {
		t.Errorf("clone command = %q, want %q", view.CloneCommand, want)
	}
	if view.Source != "disk" {
		t.Errorf("source = %q, want disk", view.Source)
	}
	if len(view.EffectiveHosts) == 0 || view.PackageManager != "pip" {
		t.Errorf("structured fields incomplete: %+v", view)
	}
}

// TestLiveFromLock: running/paused/stopped/dead derive from the daemon's
// flock plus the recorded status — a genuinely live answer with zero
// daemon contact.
func TestLiveFromLock(t *testing.T) {
	cases := []struct {
		name     string
		status   string
		persist  bool
		holdLock bool
		want     string
	}{
		{"running", session.StatusReady, false, true, "running"},
		{"paused", session.StatusPaused, false, true, "paused"},
		{"starting", session.StatusStarting, false, true, "starting"},
		{"parked", session.StatusStopped, true, false, "stopped"},
		{"dead", session.StatusReady, false, false, "dead"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := shortRoot(t)
			spec := session.Spec{Name: "box", Persist: tc.persist}
			if err := spec.Validate(); err != nil {
				t.Fatal(err)
			}
			saveSession(t, root, &session.State{Spec: spec, Status: tc.status, Created: time.Now(), Booted: time.Now()})
			if tc.holdLock {
				holdDaemonLock(t, root, "box")
			}
			s, hp := newTestServerAt(t, root)
			var view sessionView
			if code := getJSON(t, s, hp, "/api/sessions/box", &view); code != http.StatusOK {
				t.Fatalf("GET session: %d", code)
			}
			if view.Live != tc.want {
				t.Errorf("Live = %q, want %q", view.Live, tc.want)
			}
		})
	}
}

// TestStopReasonRendered: every stop reason the daemon records reaches the
// client, so the UI can say why a box is off in words.
func TestStopReasonRendered(t *testing.T) {
	reasons := []string{
		session.StopRequested,
		session.StopIdle,
		session.StopMaxAge,
		session.StopTerminated,
		session.StopForUpdate,
	}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			root := shortRoot(t)
			spec := session.Spec{Name: "box", Persist: true}
			if err := spec.Validate(); err != nil {
				t.Fatal(err)
			}
			saveSession(t, root, &session.State{
				Spec: spec, Status: session.StatusStopped,
				Created: time.Now(), Stopped: time.Now(), StopReason: reason,
			})
			s, hp := newTestServerAt(t, root)
			var view sessionView
			if code := getJSON(t, s, hp, "/api/sessions/box", &view); code != http.StatusOK {
				t.Fatalf("GET session: %d", code)
			}
			if view.State.StopReason != reason {
				t.Errorf("stop_reason = %q, want %q", view.State.StopReason, reason)
			}
		})
	}
}

func TestZeroGrantSurfaced(t *testing.T) {
	root := shortRoot(t)
	zero := session.Spec{Name: "zero", Runtime: "python3"}
	granting := session.Spec{Name: "granting", ForwardPorts: []int{8080}}
	for _, sp := range []*session.Spec{&zero, &granting} {
		if err := sp.Validate(); err != nil {
			t.Fatal(err)
		}
		saveSession(t, root, &session.State{Spec: *sp, Status: session.StatusReady, Created: time.Now()})
	}
	s, hp := newTestServerAt(t, root)
	var view sessionsView
	if code := getJSON(t, s, hp, "/api/sessions", &view); code != http.StatusOK {
		t.Fatalf("GET sessions: %d", code)
	}
	got := map[string]bool{}
	for _, row := range view.Sessions {
		got[row.State.Spec.Name] = row.ZeroGrant
	}
	if !got["zero"] {
		t.Error("zero-grant session not surfaced as zero_grant")
	}
	if got["granting"] {
		t.Error("granting session surfaced as zero_grant")
	}
	if view.Source != "disk" {
		t.Errorf("source = %q, want disk", view.Source)
	}
}

// fakeOps records every seam call, fails with crafted errors, and can hold
// a lifecycle verb open — for the tests that need the seam observable.
type fakeOps struct {
	mu        sync.Mutex
	calls     []string
	infoErr   error
	info      session.Info
	pauseErr  error
	createErr error
	// pauseGate, when non-nil, blocks Pause until closed — the "blocked
	// behind a long exec" case.
	pauseGate chan struct{}
}

func (f *fakeOps) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeOps) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeOps) List() ([]session.Info, error) {
	f.record("List")
	return nil, nil
}
func (f *fakeOps) Info(name string) (session.Info, error) {
	f.record("Info " + name)
	if f.infoErr != nil {
		return session.Info{}, f.infoErr
	}
	return f.info, nil
}
func (f *fakeOps) Logs(name string, lines int) (string, error) {
	f.record("Logs " + name)
	return "", nil
}
func (f *fakeOps) DiskBytes(name string) int64 {
	f.record("DiskBytes " + name)
	return 0
}
func (f *fakeOps) Ping(name string) (*session.State, error) {
	f.record("Ping " + name)
	return &session.State{Spec: session.Spec{Name: name}, Status: session.StatusReady}, nil
}
func (f *fakeOps) ListProcesses(ctx context.Context, name string) ([]session.ProcessStatus, error) {
	f.record("ListProcesses " + name)
	return nil, nil
}
func (f *fakeOps) Pause(name string) (*session.State, error) {
	f.record("Pause " + name)
	if f.pauseGate != nil {
		<-f.pauseGate
	}
	if f.pauseErr != nil {
		return nil, f.pauseErr
	}
	return &session.State{Spec: session.Spec{Name: name}, Status: session.StatusPaused}, nil
}
func (f *fakeOps) StartProcess(ctx context.Context, name, process string, opts session.ProcessOptions) error {
	auto := "nil"
	if opts.Autostart != nil {
		auto = fmt.Sprintf("%v", *opts.Autostart)
	}
	f.record(fmt.Sprintf("StartProcess %s %s cmd=%q port=%d auto=%s confirm=%v",
		name, process, opts.Command, opts.ReadyPort, auto, opts.ConfirmAutostart))
	return nil
}
func (f *fakeOps) StopProcess(ctx context.Context, name, process string) error {
	f.record("StopProcess " + name + " " + process)
	return nil
}
func (f *fakeOps) RestartProcess(ctx context.Context, name, process string) error {
	f.record("RestartProcess " + name + " " + process)
	return nil
}
func (f *fakeOps) Resume(ctx context.Context, name string) (*session.State, error) {
	f.record("Resume " + name)
	return &session.State{Spec: session.Spec{Name: name}, Status: session.StatusReady}, nil
}
func (f *fakeOps) Stop(ctx context.Context, name string) error {
	f.record("Stop " + name)
	return nil
}
func (f *fakeOps) Destroy(ctx context.Context, name string) error {
	f.record("Destroy " + name)
	return nil
}
func (f *fakeOps) Update(ctx context.Context, spec session.Spec) (*session.State, error) {
	f.record("Update " + spec.Name)
	return &session.State{Spec: spec, Status: session.StatusReady}, nil
}
func (f *fakeOps) Create(ctx context.Context, spec session.Spec, progress io.Writer) error {
	f.record(fmt.Sprintf("Create %s digest=%s repo=%q hosts=%v persist=%v",
		spec.Name, spec.Digest(), spec.RepoDir, spec.AllowHosts, spec.Persist))
	if f.createErr != nil {
		return f.createErr
	}
	fmt.Fprintf(progress, "booting %s\n", spec.Name)
	return nil
}

// TestSessionErrorReachesClientVerbatim: session-layer error text carries
// the recovery instructions, so the API must pass it through byte-for-byte
// — a multi-line message included.
func TestSessionErrorReachesClientVerbatim(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	crafted := "session \"work\" did not stop in time\n  otherwise `kill 1234`, then run this again\nline three"
	s.ops = &fakeOps{infoErr: fmt.Errorf("%s", crafted)}

	var apiErr apiError
	if code := getJSON(t, s, hp, "/api/sessions/work", &apiErr); code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", code)
	}
	if apiErr.Error != crafted {
		t.Errorf("error not verbatim:\n--- got ---\n%q\n--- want ---\n%q", apiErr.Error, crafted)
	}
	if apiErr.Kind != "unknown" || apiErr.Source != "disk" {
		t.Errorf("kind/source = %q/%q", apiErr.Kind, apiErr.Source)
	}
}

// TestSessionNameValidation: a name that fails the session alphabet is
// refused with 400 BEFORE the seam is touched — the guard against
// path-shaped names reaching the filesystem, proven by the fake recording
// zero calls.
func TestSessionNameValidation(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := &fakeOps{}
	s.ops = fake

	bad := []string{
		"%2e%2e%2f",              // decodes to "../"
		"..%2fother",             // ".." + slash
		"UPPER",                  // wrong case
		strings.Repeat("a", 200), // way past the cap
		"a_b",                    // underscore not in the alphabet
		"%2e%2e",                 // decodes to ".."
		"..%00",                  // null byte
	}
	for _, name := range bad {
		for _, sub := range []string{"", "/policy", "/logs"} {
			r := get(s, hp, "/api/sessions/"+name+sub)
			w := do(s, r)
			// 400 invalid (reached the validator) or 404 (the mux cleaned
			// the path away first) both keep the seam untouched; anything
			// else is a hole.
			if w.Code != http.StatusBadRequest && w.Code != http.StatusNotFound {
				t.Errorf("GET sessions/%s%s: status %d", name, sub, w.Code)
			}
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("invalid names reached the seam: %v", fake.calls)
	}

	// And a valid name does reach it, so the test cannot pass vacuously.
	do(s, get(s, hp, "/api/sessions/valid-name"))
	if len(fake.calls) != 1 {
		t.Fatalf("valid name did not reach the seam exactly once: %v", fake.calls)
	}
}

// TestNoExecOrFileRoutes pins the entire route surface to a literal list.
// Adding a route — an exec, a file read, anything — fails this test until
// the list is deliberately grown, which is the point: scope creep needs a
// diff here, not just a reviewer's attention.
func TestNoExecOrFileRoutes(t *testing.T) {
	s, _ := newTestServer(t)
	want := []string{
		"GET /{$}",
		"GET /o/{code}",
		"GET /assets/app.js",
		"GET /assets/app.css",
		"GET /api/meta",
		"GET /api/sessions",
		"GET /api/sessions/{name}",
		"GET /api/sessions/{name}/policy",
		"GET /api/sessions/{name}/logs",
		"GET /api/events",
		"GET /api/jobs/{id}",
		"POST /api/sessions/{name}/probe",
		"POST /api/sessions/{name}/pause",
		"POST /api/sessions/{name}/resume",
		"POST /api/sessions/{name}/stop",
		"POST /api/sessions/{name}/destroy",
		"GET /api/sessions/{name}/edit",
		"POST /api/sessions/{name}/preview",
		"POST /api/sessions/{name}/update",
		"GET /api/approvals",
		"POST /api/approvals/{id}/decision",
		// assist is the deliberate exception to "no exec route": it does
		// not add exec to the seam — it runs the operator's Claude CLI,
		// which acts through the MCP surface under the approved policy.
		"POST /api/sessions/{name}/assist",
		// M7: manual process control. A managed process is not a grant —
		// it runs what the approved policy already permits — and autostart
		// cannot be armed from this surface.
		"POST /api/sessions/{name}/processes",
		"POST /api/sessions/{name}/processes/{proc}/stop",
		"POST /api/sessions/{name}/processes/{proc}/restart",
		// M8: composing a new sandbox. The human is the composer, and the
		// apply step recomputes the digest of the summary it displayed —
		// the same ceremony M4's editor keeps. Still no exec, no file
		// route, and nothing here touches a box that already exists.
		"GET /api/new",
		"POST /api/new/preview",
		"POST /api/new/create",
		// M9: the agent-led composer. Claude drafts, the human approves —
		// the draft is job-record data that prefills the form, and the
		// preview/create ceremony above is what applies anything.
		"POST /api/new/assist",
	}
	got := append([]string(nil), s.routes...)
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("route surface changed:\n got  %v\n want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("route surface changed:\n got  %v\n want %v", got, want)
		}
	}
	// The words that must never appear in a pattern, whatever the list
	// above evolves into. The process routes are the deliberate exemption
	// (M7): a managed process is not a grant, and its restart route
	// necessarily carries "start". Exempting exact patterns — never a
	// prefix — keeps the guard on every future route.
	exempt := map[string]bool{
		"POST /api/sessions/{name}/processes/{proc}/restart": true,
	}
	for _, r := range got {
		if exempt[r] {
			continue
		}
		for _, banned := range []string{"exec", "file", "install", "start", "write"} {
			if strings.Contains(r, banned) {
				t.Errorf("route %q contains %q — the UI does not run code or touch workspaces", r, banned)
			}
		}
	}
}

// TestLogsClamped: the tail is bounded in lines and bytes however large
// the log grows.
func TestLogsClamped(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "big"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusReady, Created: time.Now()})
	// A log line well over maxLogBytes/2000 so the byte cap, not the line
	// cap, is what binds.
	line := strings.Repeat("x", 1024)
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "%d %s\n", i, line)
	}
	if err := os.WriteFile(session.LogPath(root, "big"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	s, hp := newTestServerAt(t, root)
	var view logsView
	if code := getJSON(t, s, hp, "/api/sessions/big/logs?n=999999", &view); code != http.StatusOK {
		t.Fatalf("logs: %d", code)
	}
	if len(view.Log) > maxLogBytes {
		t.Errorf("log tail is %d bytes, cap is %d", len(view.Log), maxLogBytes)
	}
	if !view.Truncated {
		t.Error("truncation not reported")
	}
	if !strings.HasSuffix(strings.TrimRight(view.Log, "\n"), line) {
		t.Error("tail did not keep the end of the log")
	}
}

func TestSessionNotFound(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	var apiErr apiError
	if code := getJSON(t, s, hp, "/api/sessions/ghost", &apiErr); code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", code)
	}
	if apiErr.Kind != "not_found" {
		t.Errorf("kind = %q, want not_found", apiErr.Kind)
	}
	if apiErr.Hint == "" {
		t.Error("not_found should hint at `sandbox list`")
	}
}
