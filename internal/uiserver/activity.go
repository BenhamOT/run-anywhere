package uiserver

// The request memory: a small, disk-backed record of what this window was
// asked to do and what came of it. One JSON line per finished job or
// refused request, kept at <root>/.ui-activity.jsonl (a FILE, not a
// directory — session.List treats every directory under the root as a
// session name, exactly the .ui-token lesson).
//
// Why it exists: the assist and compose panes run the operator's Claude,
// and "the update failed yesterday and the box has been odd since" is the
// kind of report Claude can only act on if the machine remembers it. The
// memory is on disk so it survives a UI restart — the failure the operator
// asks about is usually older than the current `runanywhere ui` process.
//
// What it is NOT, stated plainly:
//   - It is not an audit record and never evidence of approval — the
//     approval queue (docs/approval.md) is that, and it lives OUTSIDE the
//     session root for a reason. This file records outcomes only.
//   - It carries no secret values (errors and hints never do), no policy
//     summaries, and no transcripts — a verb, an outcome, the error text
//     the operator already saw, and the hint that went with it.
//   - Writing it is best-effort by design: a full disk must fail the verb
//     with the verb's own error, never with a bookkeeping error.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// activityFileName lives directly under the session root, next to
	// .ui-token.
	activityFileName = ".ui-activity.jsonl"
	// activityKeep is how many entries a compaction keeps — enough history
	// to troubleshoot with, small enough to ride a prompt's context.
	activityKeep = 200
	// activityMaxFieldRunes caps each free-text field; a session-layer
	// error can be long, and the memory must stay a memory, not a log.
	activityMaxFieldRunes = 500
)

// activityCompactBytes is when a write triggers a compaction. A var so the
// test can lower it; the default keeps the file well under a megabyte.
var activityCompactBytes int64 = 256 << 10

// activityEntry is one remembered request. Outcome is "ok", "error"
// (the verb ran and failed), or "refused" (the server refused it before
// anything ran — a digest mismatch, a validation failure).
type activityEntry struct {
	Time    time.Time `json:"time"`
	Session string    `json:"session"`
	Verb    string    `json:"verb"`
	Outcome string    `json:"outcome"`
	Error   string    `json:"error,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

type activityLog struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
}

func newActivityLog(root string, now func() time.Time) *activityLog {
	return &activityLog{path: filepath.Join(root, activityFileName), now: now}
}

// record appends one entry, best-effort. Every free-text field is capped,
// and a file grown past the bound is compacted to its newest entries.
func (a *activityLog) record(e activityEntry) {
	if e.Time.IsZero() {
		e.Time = a.now()
	}
	e.Error = truncateRunes(e.Error, activityMaxFieldRunes)
	e.Detail = truncateRunes(e.Detail, activityMaxFieldRunes)
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, werr := f.Write(append(line, '\n'))
	fi, serr := f.Stat()
	f.Close()
	if werr != nil || serr != nil {
		return
	}
	if fi.Size() > activityCompactBytes {
		a.compactLocked()
	}
}

// compactLocked rewrites the file with its newest activityKeep entries,
// temp-then-rename so a reader never sees a half-written memory.
func (a *activityLog) compactLocked() {
	entries := a.readLocked()
	if len(entries) > activityKeep {
		entries = entries[len(entries)-activityKeep:]
	}
	var b strings.Builder
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return
	}
	os.Rename(tmp, a.path)
}

// recent returns the newest n entries, oldest first. An empty sessionName
// matches every session; otherwise entries for that session only.
func (a *activityLog) recent(sessionName string, n int) []activityEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := a.readLocked()
	var out []activityEntry
	for _, e := range all {
		if sessionName == "" || e.Session == sessionName {
			out = append(out, e)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

func (a *activityLog) readLocked() []activityEntry {
	f, err := os.Open(a.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []activityEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4<<10), 64<<10)
	for sc.Scan() {
		var e activityEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Verb != "" {
			out = append(out, e)
		}
	}
	return out
}

// activityLines renders entries for a prompt or a report, oldest first —
// one plain line each, so the reader (a human or Claude) needs no schema.
func activityLines(entries []activityEntry) []string {
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		var b strings.Builder
		b.WriteString(e.Time.UTC().Format("2006-01-02 15:04 UTC"))
		b.WriteString(" — ")
		b.WriteString(e.Verb)
		if e.Session != "" {
			b.WriteString(" on ")
			b.WriteString(e.Session)
		}
		b.WriteString(": ")
		b.WriteString(e.Outcome)
		if e.Error != "" {
			b.WriteString(" — ")
			b.WriteString(e.Error)
		}
		if e.Detail != "" {
			b.WriteString(" (")
			b.WriteString(e.Detail)
			b.WriteString(")")
		}
		lines = append(lines, b.String())
	}
	return lines
}

// recordJob turns a finished job into a memory entry. It is the jobRunner's
// completion hook, so every verb that runs as a job is remembered the same
// way — assist and compose included, whose failures are exactly what the
// next assist run is asked to explain.
func (s *Server) recordJob(job jobState) {
	outcome := "ok"
	if job.Error != "" {
		outcome = "error"
	}
	detail := job.Hint
	switch res := job.Result.(type) {
	case *specDraft:
		if res != nil {
			detail = joinDetail(detail, "a policy draft was produced")
		}
	case *assistOutcome:
		if res != nil && res.Request != nil {
			detail = joinDetail(detail, "Claude raised a policy-change request")
		}
	}
	s.activity.record(activityEntry{
		Session: job.Session,
		Verb:    job.Verb,
		Outcome: outcome,
		Error:   job.Error,
		Detail:  detail,
	})
}

// recordRefusal remembers a request the server refused before any job ran —
// the digest mismatches and validation failures that make a human say "the
// UI will not let me", which is exactly what Claude is later asked about.
func (s *Server) recordRefusal(sessionName, verb string, e apiError) {
	s.activity.record(activityEntry{
		Session: sessionName,
		Verb:    verb,
		Outcome: "refused",
		Error:   e.Error,
		Detail:  e.Hint,
	})
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
