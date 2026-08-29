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
	// Transcript is line-by-line progress for verbs that produce it (the
	// assist verb streams Claude's work here). Capped; the oldest lines
	// drop first and TranscriptTruncated says so.
	Transcript          []string `json:"transcript,omitempty"`
	TranscriptTruncated bool     `json:"transcript_truncated,omitempty"`
	// Result is a verb's structured outcome, set once at completion and
	// never mutated after — a compose job carries its spec draft here, an
	// assist job its policy-change request. It is DATA for the browser to
	// display and prefill forms with; nothing server-side acts on it.
	Result any `json:"result,omitempty"`
}

const (
	// transcriptMaxLines bounds a job's memory: a runaway run keeps the
	// newest lines, which are the ones that say what it is doing now.
	transcriptMaxLines = 500
	// transcriptMaxLineRunes bounds one line; a tool result pasted whole
	// belongs in the session log, not the job record.
	transcriptMaxLineRunes = 2000
)

// jobTimeouts bound each verb's server-side run. Pause and stop carry the
// session layer's own deadlines inside them; resume may boot a whole VM.
var jobTimeouts = map[string]time.Duration{
	"pause": 3 * time.Minute,
	// create boots a fresh VM and provisions a runtime; the first boot on a
	// machine downloads the guest base image (~600 MB on vz), which is what
	// session.Start's own 15-minute default is sized for. This bound sits
	// above it, so the session layer's message is what a slow boot produces,
	// not a job timeout that says less.
	"create":  20 * time.Minute,
	"resume":  10 * time.Minute,
	"stop":    3 * time.Minute,
	"destroy": 5 * time.Minute,
	// assist and compose run a whole agentic loop; the newer Claude CLI
	// has no --max-turns flag, so this timeout is the bound on a runaway
	// run.
	"assist":  15 * time.Minute,
	"compose": 15 * time.Minute,
	// The process verbs carry the session client's own deadlines inside
	// them (3–4 m); these add slack, never a tighter squeeze.
	"process start":   5 * time.Minute,
	"process stop":    4 * time.Minute,
	"process restart": 5 * time.Minute,
}

type jobRunner struct {
	mu     sync.Mutex
	byID   map[string]*jobState
	active map[string]string // session name → running job id
	now    func() time.Time
	// onDone, when set, gets a snapshot of every finished job — the request
	// memory's hook. It runs outside the lock and must not block.
	onDone func(jobState)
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

// start begins verb for sessionName. fn gets an emit callback that appends
// one line to the job's transcript; verbs with nothing to stream ignore it.
// A non-nil result from fn lands on the job record for the browser. The
// waiting note is published into the job while fn is still running —
// first at 2s, then every second with a growing clock.
func (j *jobRunner) start(sessionName, verb string, fn func(ctx context.Context, emit func(string)) (any, error)) (string, error) {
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

	emit := func(line string) {
		line = truncateRunes(line, transcriptMaxLineRunes)
		j.mu.Lock()
		defer j.mu.Unlock()
		if job.Done {
			return
		}
		if len(job.Transcript) >= transcriptMaxLines {
			job.Transcript = append(job.Transcript[1:len(job.Transcript):len(job.Transcript)], line)
			job.TranscriptTruncated = true
			return
		}
		job.Transcript = append(job.Transcript, line)
	}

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
		result, err := fn(ctx, emit)
		j.mu.Lock()
		job.Done = true
		job.Note = ""
		delete(j.active, sessionName)
		// Result is set exactly once, under the lock, and the value is
		// never mutated after — get()'s shallow copy stays race-free. A
		// failed run may still carry one (Claude's report of what the
		// policy blocked arrives with the block itself).
		if result != nil {
			job.Result = result
		}
		if err != nil {
			job.Error = err.Error()
			job.Kind, job.Hint = classifyJobError(verb, err, ctx)
		}
		// The completion hook gets a snapshot without the transcript — the
		// request memory keeps outcomes, never logs.
		snapshot := *job
		snapshot.Transcript = nil
		hook := j.onDone
		j.mu.Unlock()
		if hook != nil {
			hook(snapshot)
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
	case "create":
		return fmt.Sprintf("still working after %s — a new box boots a VM, and the first one on this machine downloads the guest image.", elapsed)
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
	cp := *job
	// The transcript is a slice; the copy must own its own backing array or
	// a later emit could write under a reader's feet.
	cp.Transcript = append([]string(nil), job.Transcript...)
	return cp, true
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
