package uiserver

// M3 tests: lifecycle jobs, the destroy gate, SSE, and shutdown behaviour.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"runanywhere/internal/session"
)

func postJSON(t *testing.T, s *Server, hostPort, path, body string, into any) int {
	t.Helper()
	w := do(s, post(s, hostPort, path, body))
	if into != nil && w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatalf("POST %s: bad JSON (%v): %s", path, err, w.Body.String())
		}
	}
	return w.Code
}

// waitJob polls a job until it finishes.
func waitJob(t *testing.T, s *Server, hostPort, id string) jobState {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var job jobState
		if code := getJSON(t, s, hostPort, "/api/jobs/"+id, &job); code != http.StatusOK {
			t.Fatalf("GET job: %d", code)
		}
		if job.Done {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never finished", id)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestProbeIsTheOnlyRouteThatDials is the single most valuable test in the
// package: the idle-timer invariant as a test. Every read route stays off
// the daemon's socket; the explicit probe is what touches it.
func TestProbeIsTheOnlyRouteThatDials(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "work", Persist: true}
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
	// Every read surface, including the SSE snapshot builder.
	for i := 0; i < 20; i++ {
		do(s, get(s, hp, "/api/sessions"))
		do(s, get(s, hp, "/api/sessions/work"))
		do(s, get(s, hp, "/api/sessions/work/policy"))
		do(s, get(s, hp, "/api/sessions/work/logs"))
		s.sse.snapshot(true)
	}
	time.Sleep(50 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("read surfaces dialed the daemon %d time(s)", n)
	}

	// The probe is the explicit user action that does dial.
	postJSON(t, s, hp, "/api/sessions/work/probe", `{}`, nil)
	deadline := time.Now().Add(2 * time.Second)
	for dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if dials.Load() == 0 {
		t.Fatal("probe never dialed the daemon socket")
	}
}

// TestPauseJobReportsWaiting: a pause blocked behind a long exec publishes
// a growing clock into the job, so the user sees a waiting state and never
// a frozen button.
func TestPauseJobReportsWaiting(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := &fakeOps{pauseGate: make(chan struct{})}
	s.ops = fake

	var accepted jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/pause", `{}`, &accepted); code != http.StatusAccepted {
		t.Fatalf("pause: %d", code)
	}

	// The note appears once the job has been running ≥2s.
	deadline := time.Now().Add(6 * time.Second)
	var note string
	for {
		var job jobState
		getJSON(t, s, hp, "/api/jobs/"+accepted.JobID, &job)
		if job.Note != "" {
			note = job.Note
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("blocked pause never published a waiting note")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(note, "still waiting") || !strings.Contains(note, "exec queue") {
		t.Errorf("waiting note = %q", note)
	}

	close(fake.pauseGate)
	job := waitJob(t, s, hp, accepted.JobID)
	if job.Error != "" {
		t.Fatalf("pause failed: %s", job.Error)
	}
	if job.Note != "" {
		t.Error("finished job still carries a waiting note")
	}
}

// TestOneJobPerSession: a second lifecycle request while one runs gets 409
// with the EXISTING job's id, so the UI attaches instead of stacking work.
func TestOneJobPerSession(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := &fakeOps{pauseGate: make(chan struct{})}
	s.ops = fake

	var first jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/pause", `{}`, &first); code != http.StatusAccepted {
		t.Fatalf("first pause: %d", code)
	}
	var second jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/stop", `{}`, &second); code != http.StatusConflict {
		t.Fatalf("second verb while busy: %d, want 409", code)
	}
	if second.JobID != first.JobID {
		t.Errorf("409 carried job %q, want the existing %q", second.JobID, first.JobID)
	}
	// A different session is not blocked.
	var other jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/other/stop", `{}`, &other); code != http.StatusAccepted {
		t.Fatalf("other session blocked: %d", code)
	}
	close(fake.pauseGate)
	waitJob(t, s, hp, first.JobID)
}

// TestDestroyRequiresMatchingConfirmName: the typed-name gate is enforced
// server-side — a wrong name is a 400 with no action taken.
func TestDestroyRequiresMatchingConfirmName(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "keeper", Persist: true}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})
	s, hp := newTestServerAt(t, root)

	var apiErr apiError
	body := fmt.Sprintf(`{"confirm_name":"kepler","digest":%q}`, spec.Digest())
	if code := postJSON(t, s, hp, "/api/sessions/keeper/destroy", body, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("wrong confirm name: %d, want 400", code)
	}
	if apiErr.Kind != "invalid" {
		t.Errorf("kind = %q", apiErr.Kind)
	}
	if _, err := os.Stat(session.Dir(root, "keeper")); err != nil {
		t.Fatal("session dir gone after refused destroy")
	}

	// The right name and digest destroy it.
	var accepted jobAccepted
	body = fmt.Sprintf(`{"confirm_name":"keeper","digest":%q}`, spec.Digest())
	if code := postJSON(t, s, hp, "/api/sessions/keeper/destroy", body, &accepted); code != http.StatusAccepted {
		t.Fatalf("destroy: %d", code)
	}
	if job := waitJob(t, s, hp, accepted.JobID); job.Error != "" {
		t.Fatalf("destroy failed: %s", job.Error)
	}
	if _, err := os.Stat(session.Dir(root, "keeper")); !os.IsNotExist(err) {
		t.Fatal("destroy did not remove the session dir")
	}
}

// TestDestroyRefusesOnDigestDrift: a destroy armed against a policy the
// box no longer has is refused, the same way UpdateDigest refuses a
// replayed approval.
func TestDestroyRefusesOnDigestDrift(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "moved", Persist: true}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})
	s, hp := newTestServerAt(t, root)

	var apiErr apiError
	body := `{"confirm_name":"moved","digest":"sha256:stale"}`
	if code := postJSON(t, s, hp, "/api/sessions/moved/destroy", body, &apiErr); code != http.StatusConflict {
		t.Fatalf("stale digest: %d, want 409", code)
	}
	if !strings.Contains(apiErr.Error, "changed since") {
		t.Errorf("error = %q", apiErr.Error)
	}
	if _, err := os.Stat(session.Dir(root, "moved")); err != nil {
		t.Fatal("session dir gone after refused destroy")
	}
}

// sseClient subscribes to the stream over a real listener and hands back
// data frames.
type sseClient struct {
	events chan string
	cancel func()
}

func subscribeSSE(t *testing.T, base, token string) *sseClient {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-RunAnywhere-Token", token)
	ctx, cancel := context.WithCancel(context.Background())
	req = req.WithContext(ctx)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("subscribe: %d", res.StatusCode)
	}
	c := &sseClient{events: make(chan string, 16), cancel: func() {
		cancel()
		res.Body.Close()
	}}
	go func() {
		defer close(c.events)
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				c.events <- strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	t.Cleanup(c.cancel)
	return c
}

// liveServer runs the real Handler on a real listener with the Host check
// aligned to the listener's address.
func liveServer(t *testing.T, root string, opts Options) (*Server, string) {
	t.Helper()
	opts.Root = root
	s, err := New("test", io.Discard, opts)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	s.setHostPort(strings.TrimPrefix(ts.URL, "http://"))
	return s, ts.URL
}

// TestSSEEmitsOnlyOnChange: one event on subscribe, silence while nothing
// changes, one event when the disk state moves.
func TestSSEEmitsOnlyOnChange(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "one"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusReady, Created: time.Now()})

	s, base := liveServer(t, root, Options{Poll: 250 * time.Millisecond})
	c := subscribeSSE(t, base, s.token)

	// The initial snapshot.
	select {
	case ev := <-c.events:
		if !strings.Contains(ev, `"one"`) {
			t.Fatalf("initial snapshot missing the session: %s", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no initial snapshot")
	}

	// Nothing changes → nothing arrives (heartbeats are comments, not data).
	select {
	case ev := <-c.events:
		t.Fatalf("event with no state change: %s", ev)
	case <-time.After(1 * time.Second):
	}

	// A state change → exactly one event.
	spec2 := session.Spec{Name: "two"}
	if err := spec2.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec2, Status: session.StatusReady, Created: time.Now()})
	select {
	case ev := <-c.events:
		if !strings.Contains(ev, `"two"`) {
			t.Fatalf("change event missing the new session: %s", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("state change never reached the stream")
	}
}

func TestPollerStopsWithNoSubscribers(t *testing.T) {
	root := shortRoot(t)
	s, base := liveServer(t, root, Options{Poll: 250 * time.Millisecond})

	c := subscribeSSE(t, base, s.token)
	<-c.events // initial snapshot: subscribed
	if !s.sse.active() {
		t.Fatal("poller not running with a subscriber")
	}
	c.cancel()
	deadline := time.Now().Add(5 * time.Second)
	for s.sse.active() {
		if time.Now().After(deadline) {
			t.Fatal("poller still running after the last subscriber left")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestIdleExitShutsDown: the server bounds how long the listener and the
// token file exist with no one using them.
func TestIdleExitShutsDown(t *testing.T) {
	root := shortRoot(t)
	s, err := New("test", io.Discard, Options{Root: root, IdleExit: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), io.Discard) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle exit never fired")
	}
	if _, err := os.Stat(s.tokenPath()); !os.IsNotExist(err) {
		t.Error("token file survived the idle exit")
	}
}

// TestGracefulShutdown: ctx cancel stops the server promptly even with a
// live SSE subscriber holding a connection open.
func TestGracefulShutdown(t *testing.T) {
	root := shortRoot(t)
	s, err := New("test", io.Discard, Options{Root: root, IdleExit: -1, Poll: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, io.Discard) }()

	deadline := time.Now().Add(5 * time.Second)
	for s.URL() == "" {
		if time.Now().After(deadline) {
			t.Fatal("server never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c := subscribeSSE(t, s.URL(), s.token)
	<-c.events // subscribed

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return on ctx cancel with a live SSE stream")
	}
	if _, err := os.Stat(s.tokenPath()); !os.IsNotExist(err) {
		t.Error("token file survived shutdown")
	}
}

// TestSSESubscriberCap: the ninth subscriber is refused, with a real error
// (it holds a valid token; uniform 404s are for the unauthenticated).
func TestSSESubscriberCap(t *testing.T) {
	root := shortRoot(t)
	s, base := liveServer(t, root, Options{Poll: 250 * time.Millisecond})
	for i := 0; i < maxSubscribers; i++ {
		c := subscribeSSE(t, base, s.token)
		<-c.events
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/api/events", nil)
	req.Header.Set("X-RunAnywhere-Token", s.token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ninth subscriber: %d, want 503", res.StatusCode)
	}
}
