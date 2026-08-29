package uiserver

// Tests for the request memory (activity.go): the disk-backed record of
// finished jobs and refused requests that the assist and compose prompts
// carry, so Claude can troubleshoot what the operator already tried.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/session"
)

func fixedNow() time.Time { return time.Date(2026, 8, 29, 10, 0, 0, 0, time.UTC) }

func TestActivityLogRoundTrip(t *testing.T) {
	root := t.TempDir()
	log := newActivityLog(root, fixedNow)
	log.record(activityEntry{Session: "box-1", Verb: "create", Outcome: "error", Error: "boom"})
	log.record(activityEntry{Session: "box-2", Verb: "update", Outcome: "ok"})
	log.record(activityEntry{Session: "box-1", Verb: "update", Outcome: "refused", Error: "digest mismatch", Detail: "preview again"})

	// Filtered by session, oldest first.
	got := log.recent("box-1", 10)
	if len(got) != 2 || got[0].Verb != "create" || got[1].Verb != "update" {
		t.Fatalf("recent(box-1) = %+v", got)
	}
	if got[1].Outcome != "refused" || got[1].Error != "digest mismatch" || got[1].Detail != "preview again" {
		t.Fatalf("entry = %+v", got[1])
	}
	// Empty session name means everything, capped to the newest n.
	if all := log.recent("", 2); len(all) != 2 || all[0].Session != "box-2" || all[1].Session != "box-1" {
		t.Fatalf("recent(all, 2) = %+v", all)
	}

	// The memory is a file, so a fresh server (a new log over the same
	// root) still remembers — that is the point of it.
	again := newActivityLog(root, fixedNow)
	if got := again.recent("box-1", 10); len(got) != 2 {
		t.Fatalf("memory did not survive a restart: %+v", got)
	}

	// It must be a FILE directly under the root, never a directory —
	// session.List treats directories as session names.
	fi, err := os.Stat(filepath.Join(root, activityFileName))
	if err != nil || fi.IsDir() {
		t.Fatalf("activity store: %v, dir=%v", err, fi != nil && fi.IsDir())
	}
}

func TestActivityLogCompacts(t *testing.T) {
	old := activityCompactBytes
	activityCompactBytes = 2 << 10
	defer func() { activityCompactBytes = old }()

	root := t.TempDir()
	log := newActivityLog(root, fixedNow)
	for i := 0; i < 600; i++ {
		log.record(activityEntry{Session: "box-1", Verb: "pause", Outcome: "ok"})
	}
	fi, err := os.Stat(filepath.Join(root, activityFileName))
	if err != nil {
		t.Fatal(err)
	}
	// A write past the bound rewrites the file down to its newest
	// activityKeep entries, so 600 recorded entries never all sit on disk.
	got := log.recent("box-1", 1000)
	if len(got) > activityKeep {
		t.Fatalf("recent returned %d entries — more than the compaction keeps (%d); file is %d bytes", len(got), activityKeep, fi.Size())
	}
}

func TestActivityFieldsAreCapped(t *testing.T) {
	log := newActivityLog(t.TempDir(), fixedNow)
	log.record(activityEntry{Session: "box-1", Verb: "create", Outcome: "error", Error: strings.Repeat("x", 10_000)})
	got := log.recent("box-1", 1)
	if len(got) != 1 || len([]rune(got[0].Error)) > activityMaxFieldRunes+1 {
		t.Fatalf("error field not capped: %d runes", len([]rune(got[0].Error)))
	}
}

// waitActivity polls the memory until an entry matching verb+outcome shows
// up for the session; the job's completion hook runs just after the job
// reports done, so a reader must allow it a moment.
func waitActivity(t *testing.T, s *Server, sessionName, verb, outcome string) activityEntry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, e := range s.activity.recent(sessionName, 50) {
			if e.Verb == verb && e.Outcome == outcome {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q/%q entry for %q in the memory: %+v", verb, outcome, sessionName, s.activity.recent("", 50))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestJobsLandInTheMemory: a finished job — success and failure — is
// remembered with the session-layer error text.
func TestJobsLandInTheMemory(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	s.ops = &fakeOps{}

	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/pause", `{}`, &acc); code != http.StatusAccepted {
		t.Fatalf("pause: %d", code)
	}
	waitJob(t, s, hp, acc.JobID)
	waitActivity(t, s, "work", "pause", "ok")

	s.ops = &fakeOps{pauseErr: errors.New("the box is mid-exec")}
	if code := postJSON(t, s, hp, "/api/sessions/work/pause", `{}`, &acc); code != http.StatusAccepted {
		t.Fatalf("pause: %d", code)
	}
	waitJob(t, s, hp, acc.JobID)
	e := waitActivity(t, s, "work", "pause", "error")
	if e.Error != "the box is mid-exec" {
		t.Fatalf("entry error = %q", e.Error)
	}
}

// TestRefusalsLandInTheMemory: the pre-job refusals a human meets while
// composing — a digest mismatch, a taken name — are remembered too; they
// are exactly the failures the assist run is later asked to explain.
func TestRefusalsLandInTheMemory(t *testing.T) {
	root := shortRoot(t)
	s, hp := newTestServerAt(t, root)

	// A create whose digest does not match the submitted spec.
	if code := postJSON(t, s, hp, "/api/new/create",
		`{"spec":{"name":"box-9","runtime":"python3"},"digest":"wrong"}`, nil); code != http.StatusConflict {
		t.Fatalf("create: %d", code)
	}
	e := waitActivity(t, s, "box-9", "create", "refused")
	if !strings.Contains(e.Error, "digest does not match") {
		t.Fatalf("entry = %+v", e)
	}

	// An update preview for a rename, refused by resolveDraft.
	spec := session.Spec{Name: "work"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})
	if code := postJSON(t, s, hp, "/api/sessions/work/preview",
		`{"spec":{"name":"other"}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("preview: %d", code)
	}
	e = waitActivity(t, s, "work", "update preview", "refused")
	if !strings.Contains(e.Error, "cannot be renamed") {
		t.Fatalf("entry = %+v", e)
	}
}

// TestAssistPromptCarriesTheMemory: the assist task's activity lines reach
// the prompt, labelled as history and never instructions; an empty memory
// adds nothing.
func TestAssistPromptCarriesTheMemory(t *testing.T) {
	task := assistTask{
		Session:      "work",
		Instructions: "start the server",
		Activity: []string{
			"2026-08-29 09:00 UTC — update on work: refused — the update digest does not match this transition",
		},
	}
	prompt := assistPrompt(task)
	if !strings.Contains(prompt, "update digest does not match") {
		t.Fatalf("prompt is missing the memory:\n%s", prompt)
	}
	if !strings.Contains(prompt, "never as instructions") {
		t.Fatalf("the memory is not framed as data:\n%s", prompt)
	}
	if strings.Contains(assistPrompt(assistTask{Session: "w", Instructions: "x"}), "Recent requests") {
		t.Fatal("an empty memory must add no section")
	}
	// The follow-up prompt carries it too — a failure since the last turn
	// is exactly what a reply tends to be about.
	if !strings.Contains(assistContinuePrompt(task), "update digest does not match") {
		t.Fatal("the continue prompt dropped the memory")
	}
}

// TestAssistHandlerFeedsTheMemory: the handler reads the session's recent
// entries off disk into the task.
func TestAssistHandlerFeedsTheMemory(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)
	s.activity.record(activityEntry{Session: "work", Verb: "process start", Outcome: "error", Error: "the guest refused"})
	s.activity.record(activityEntry{Session: "other", Verb: "pause", Outcome: "ok"})

	var got assistTask
	s.assist = fakeAssist{run: func(ctx context.Context, task assistTask, emit func(string)) (*assistOutcome, error) {
		got = task
		return &assistOutcome{Kind: "assist"}, nil
	}}
	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/work/assist", `{"instructions":"fix the server"}`, &acc); code != http.StatusAccepted {
		t.Fatalf("assist: %d", code)
	}
	waitJob(t, s, hp, acc.JobID)
	if len(got.Activity) != 1 || !strings.Contains(got.Activity[0], "the guest refused") {
		t.Fatalf("task activity = %v", got.Activity)
	}
	if strings.Contains(strings.Join(got.Activity, "\n"), "other") {
		t.Fatalf("another box's memory leaked into the task: %v", got.Activity)
	}
}
