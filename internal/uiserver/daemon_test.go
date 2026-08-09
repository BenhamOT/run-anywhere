package uiserver

// The two real-daemon tests: session.RunDaemon against the in-memory fake
// backend gives a real unix socket and a real exec queue with no VM, so the
// daemon-contacting routes are exercised against the actual wire protocol
// rather than a fake seam. selftest deliberately grows no UI case — nothing
// here is VM-dependent.

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"runanywhere/internal/sandbox/sandboxtest"
	"runanywhere/internal/session"
)

// startRealDaemon boots a daemon over root for spec and waits until its
// socket answers.
func startRealDaemon(t *testing.T, root string, spec session.Spec) {
	t.Helper()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStarting, Created: time.Now()})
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
			return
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

// TestProbeAgainstRealDaemon: the probe route asks a real daemon, and the
// answer says source "daemon" — the box's word, not the disk's.
func TestProbeAgainstRealDaemon(t *testing.T) {
	root := shortRoot(t)
	startRealDaemon(t, root, session.Spec{Name: "live"})
	s, hp := newTestServerAt(t, root)

	var view probeView
	if code := postJSON(t, s, hp, "/api/sessions/live/probe", `{}`, &view); code != http.StatusOK {
		t.Fatalf("probe: %d", code)
	}
	if view.Source != "daemon" {
		t.Errorf("source = %q, want daemon", view.Source)
	}
	if view.State == nil || view.State.Status != session.StatusReady {
		t.Errorf("probe state = %+v", view.State)
	}
	if view.Processes == nil {
		t.Error("processes should be an empty list, not null")
	}
}

// TestLifecycleJobsAgainstRealDaemon walks pause → resume → stop through
// the job routes against a real daemon and checks what the disk-only view
// reports after each verb.
func TestLifecycleJobsAgainstRealDaemon(t *testing.T) {
	root := shortRoot(t)
	startRealDaemon(t, root, session.Spec{Name: "cycle"})
	s, hp := newTestServerAt(t, root)

	run := func(verb string, wantLive string) {
		t.Helper()
		var accepted jobAccepted
		if code := postJSON(t, s, hp, "/api/sessions/cycle/"+verb, `{}`, &accepted); code != http.StatusAccepted {
			t.Fatalf("%s: %d", verb, code)
		}
		if job := waitJob(t, s, hp, accepted.JobID); job.Error != "" {
			t.Fatalf("%s failed: %s", verb, job.Error)
		}
		if wantLive == "" {
			return
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			var view sessionView
			if code := getJSON(t, s, hp, "/api/sessions/cycle", &view); code == http.StatusOK && view.Live == wantLive {
				return
			}
			if time.Now().After(deadline) {
				var view sessionView
				getJSON(t, s, hp, "/api/sessions/cycle", &view)
				t.Fatalf("after %s: live = %q, want %q", verb, view.Live, wantLive)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	run("pause", "paused")
	run("resume", "running")
	run("stop", "")

	// An ephemeral session is gone once stopped.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if code := getJSON(t, s, hp, "/api/sessions/cycle", nil); code == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stopped ephemeral session still listed")
		}
		time.Sleep(25 * time.Millisecond)
	}
}
