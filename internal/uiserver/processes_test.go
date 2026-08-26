package uiserver

// M7 tests: the manual process routes. What they pin, beyond the round
// trips: autostart can never be armed from this surface (the handler sends
// Autostart nil and ConfirmAutostart false, whatever the body says), and a
// bad process name is refused before the seam is touched.

import (
	"net/http"
	"strings"
	"testing"

	"runanywhere/internal/session"
)

func TestProcessStartRoundTrip(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{}
	s.ops = fake

	var acc jobAccepted
	body := `{"process":"web","command":"python3 -m http.server 8000","ready_port":8000}`
	if code := postJSON(t, s, hp, "/api/sessions/work/processes", body, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	want := `StartProcess work web cmd="python3 -m http.server 8000" port=8000 auto=nil confirm=false`
	found := false
	for _, c := range fake.recorded() {
		if c == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("calls = %v\nwant %q", fake.recorded(), want)
	}
}

// TestProcessStartNotesUnforwardedPort: reachability is a property of the
// approved policy, so a ready port the policy does not forward is stated in
// the job transcript — where the operator who typed the port reads it —
// while a forwarded one passes silently.
func TestProcessStartNotesUnforwardedPort(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{}
	s.ops = fake

	var acc jobAccepted
	body := `{"process":"web","command":"python3 -m http.server 8000","ready_port":8000}`
	if code := postJSON(t, s, hp, "/api/sessions/work/processes", body, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	transcript := strings.Join(job.Transcript, "\n")
	if !strings.Contains(transcript, "does not forward guest port 8000") {
		t.Fatalf("transcript = %v, want the unforwarded-port note", job.Transcript)
	}

	// The same start against a policy that forwards the port says nothing.
	spec := session.Spec{Name: "work", ForwardPorts: []int{8000}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.info = session.Info{State: session.State{Spec: spec, Status: session.StatusReady}, Live: "running"}
	fake.mu.Unlock()
	if code := postJSON(t, s, hp, "/api/sessions/work/processes", body, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	job = waitJob(t, s, hp, acc.JobID)
	if strings.Contains(strings.Join(job.Transcript, "\n"), "does not forward") {
		t.Fatalf("a forwarded port must not warn: %v", job.Transcript)
	}
}

// TestProcessStartCannotArmAutostart: a crafted body naming autostart and
// confirm fields changes nothing — the handler's request shape has no such
// fields, so the seam always gets nil/false. This is the UI half of the
// daemon's checkAutostart gate.
func TestProcessStartCannotArmAutostart(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{}
	s.ops = fake

	var acc jobAccepted
	body := `{"process":"web","command":"x","autostart":true,"confirm_autostart":true}`
	if code := postJSON(t, s, hp, "/api/sessions/work/processes", body, &acc); code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202", code)
	}
	waitJob(t, s, hp, acc.JobID)
	for _, c := range fake.recorded() {
		if strings.HasPrefix(c, "StartProcess") && !strings.Contains(c, "auto=nil confirm=false") {
			t.Fatalf("autostart reached the seam: %s", c)
		}
	}
}

func TestProcessStartRejectsBadNames(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{}
	s.ops = fake

	for _, body := range []string{
		`{"process":"","command":"x"}`,
		`{"process":"has space","command":"x"}`,
		`{"process":"../escape","command":"x"}`,
		`{"process":"web","command":"x","ready_port":-1}`,
		`{"process":"web","command":"x","ready_port":70000}`,
	} {
		var e apiError
		if code := postJSON(t, s, hp, "/api/sessions/work/processes", body, &e); code != http.StatusBadRequest {
			t.Fatalf("body %s: code = %d, want 400", body, code)
		}
	}
	for _, c := range fake.recorded() {
		if strings.HasPrefix(c, "StartProcess") {
			t.Fatalf("a refused request reached the seam: %s", c)
		}
	}
}

func TestProcessStopAndRestartRoundTrip(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{}
	s.ops = fake

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/processes/web/stop", `{}`, &acc); code != http.StatusAccepted {
		t.Fatalf("stop: code = %d, want 202", code)
	}
	waitJob(t, s, hp, acc.JobID)
	if code := postJSON(t, s, hp, "/api/sessions/work/processes/web/restart", `{}`, &acc); code != http.StatusAccepted {
		t.Fatalf("restart: code = %d, want 202", code)
	}
	waitJob(t, s, hp, acc.JobID)

	calls := strings.Join(fake.recorded(), "\n")
	if !strings.Contains(calls, "StopProcess work web") || !strings.Contains(calls, "RestartProcess work web") {
		t.Fatalf("calls = %v", fake.recorded())
	}
}

func TestProcessVerbUnknownSessionIs404(t *testing.T) {
	root := shortRoot(t)
	s, hp := newTestServerAt(t, root)
	var e apiError
	if code := postJSON(t, s, hp, "/api/sessions/ghost/processes", `{"process":"web","command":"x"}`, &e); code != http.StatusNotFound {
		t.Fatalf("code = %d, want 404", code)
	}
	if code := postJSON(t, s, hp, "/api/sessions/ghost/processes/web/stop", `{}`, &e); code != http.StatusNotFound {
		t.Fatalf("stop: code = %d, want 404", code)
	}
}
