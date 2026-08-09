package uiserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"runanywhere/internal/session"
)

// A lifecycle verb runs as a job: the POST returns 202 with a job id and
// the work continues server-side on its own context, so closing the tab
// cannot abandon a booting VM halfway. One job per session at a time; a
// second request gets 409 with the existing job's id and the UI attaches
// to that instead.
type jobState struct {
	ID      string    `json:"id"`
	Session string    `json:"session"`
	Verb    string    `json:"verb"`
	Started time.Time `json:"started"`
	Done    bool      `json:"done"`
	// Error/Kind/Hint follow apiError's contract: Error is the session
	// layer's message verbatim, Hint is uiserver's own words.
	Error string `json:"error,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Hint  string `json:"hint,omitempty"`
	// Note is live progress — the "still waiting behind an exec" line a
	// blocked pause publishes, so the user sees a clock, never a frozen
	// button.
	Note   string `json:"note,omitempty"`
	Source string `json:"source"`
}

// jobTimeouts bound each verb's server-side run. Pause and stop carry the
// session layer's own deadlines inside them; resume may boot a whole VM.
var jobTimeouts = map[string]time.Duration{
	"pause":   3 * time.Minute,
	"resume":  10 * time.Minute,
	"stop":    3 * time.Minute,
	"destroy": 5 * time.Minute,
}

type jobRunner struct {
	mu     sync.Mutex
	byID   map[string]*jobState
	active map[string]string // session name → running job id
	now    func() time.Time
}

func newJobRunner(now func() time.Time) *jobRunner {
	return &jobRunner{
		byID:   map[string]*jobState{},
		active: map[string]string{},
		now:    now,
	}
}

// errJobRunning reports the job already holding a session.
type errJobRunning struct{ id string }

func (e errJobRunning) Error() string { return "a job is already running for this session" }

// start begins verb for sessionName. waitingNote, when non-nil, is
// published into the job while fn is still running — first at 2s, then
// every second with a growing clock.
func (j *jobRunner) start(sessionName, verb string, fn func(ctx context.Context) error) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if id, busy := j.active[sessionName]; busy {
		return "", errJobRunning{id: id}
	}
	j.sweepLocked()
	id := newJobID()
	job := &jobState{
		ID:      id,
		Session: sessionName,
		Verb:    verb,
		Started: j.now(),
		Source:  "daemon",
	}
	j.byID[id] = job
	j.active[sessionName] = id

	timeout := jobTimeouts[verb]
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	// The job's context is deliberately not the request's: the tab closing
	// must not cancel a stop half-way through a VM teardown.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		err := fn(ctx)
		j.mu.Lock()
		defer j.mu.Unlock()
		job.Done = true
		job.Note = ""
		delete(j.active, sessionName)
		if err != nil {
			job.Error = err.Error()
			job.Kind, job.Hint = classifyJobError(verb, err, ctx)
		}
	}()
	// The progress ticker: a pause blocked behind a long exec sends
	// nothing while it waits (the daemon's busy callback is nil on that
	// path), so the job publishes its own clock.
	go func() {
		start := j.now()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				elapsed := j.now().Sub(start).Round(time.Second)
				if elapsed < 2*time.Second {
					continue
				}
				j.mu.Lock()
				if !job.Done {
					job.Note = waitingNote(verb, elapsed)
				}
				j.mu.Unlock()
			}
		}
	}()
	return id, nil
}

// waitingNote is what a slow verb says while it works. The pause wording
// exists because session.Pause waits behind the exec queue with no busy
// callback: the user must see a clock and a reason, never a frozen button.
func waitingNote(verb string, elapsed time.Duration) string {
	switch verb {
	case "pause":
		return fmt.Sprintf("still waiting after %s — this box may be running a command. Pause takes the exec queue, which is one deep.", elapsed)
	case "resume":
		return fmt.Sprintf("still working after %s — a stopped environment boots a fresh VM, which takes a moment.", elapsed)
	default:
		return fmt.Sprintf("still working after %s.", elapsed)
	}
}

// classifyJobError maps a failed verb onto apiError's kind vocabulary and
// adds uiserver's hint. The error text itself is never rewritten.
func classifyJobError(verb string, err error, ctx context.Context) (kind, hint string) {
	switch {
	case errors.Is(err, session.ErrNotRunning):
		return "not_running", "the box is not running; `resume` brings a persistent environment back"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout", "the " + verb + " did not finish in time — the session log says what it was doing"
	default:
		return "unknown", ""
	}
}

// get returns a copy of the job, so readers never race the runner.
func (j *jobRunner) get(id string) (jobState, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	job, ok := j.byID[id]
	if !ok {
		return jobState{}, false
	}
	return *job, true
}

// sweepLocked drops finished jobs older than an hour; the map stays small
// without a timer.
func (j *jobRunner) sweepLocked() {
	cutoff := j.now().Add(-time.Hour)
	for id, job := range j.byID {
		if job.Done && job.Started.Before(cutoff) {
			delete(j.byID, id)
		}
	}
}

func newJobID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("uiserver: crypto/rand failed: %v", err))
	}
	return "job-" + hex.EncodeToString(b)
}
