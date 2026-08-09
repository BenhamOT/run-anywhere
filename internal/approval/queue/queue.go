// Package queue is the approval queue's store: durable, timestamped
// records of "an agent asked to start this policy, and a human decided".
// It sits in its own package under internal/approval because session.Start
// is its consumer — the parent package renders session.Spec and so imports
// session, which this package must not.
//
// What a record buys, stated honestly: the agent runs as the same OS user
// as this store, so any process running as that user can write
// {"status":"approved"} into a file here. No software-only signature fixes
// that — any key the GUI could sign with is readable by the same user. The
// record raises the cost from one tool call to knowing the on-disk format;
// it stops accidents and unsophisticated prompt injection, and it stops
// nothing deliberate. An approval record is EVIDENCE of human presence,
// never proof.
//
// Records live under os.UserConfigDir()/runanywhere/approvals — never the
// session root, which RUNANYWHERE_SESSION_ROOT lets the agent choose
// (hanging the queue off it would let the constrained party pick where its
// constraint lives, and session.List would render queue dirs as phantom
// dead sessions).
package queue

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Request/approval lifecycle. pending → approved|denied|expired|canceled;
// approved → consumed|expired. An approved record has its own, shorter TTL:
// a yes that sits around is not a standing grant.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
	StatusCanceled = "canceled"
	StatusConsumed = "consumed"
)

// KindStart is the one request kind today; updates would be a second.
const KindStart = "start"

const (
	// DefaultRequestTTL bounds how long a request waits for a human.
	DefaultRequestTTL = 15 * time.Minute
	// DefaultApprovalTTL bounds how long a yes is startable.
	DefaultApprovalTTL = 5 * time.Minute
	// MaxPending caps the queue. Queue flooding is an attack on human
	// attention, and rotating would let a flood push the real request out —
	// so the cap REFUSES new requests instead.
	MaxPending = 32
)

// Requester is what the asking process says about itself. Self-reported:
// nothing here is verified, and surfaces must label it that way.
type Requester struct {
	PID    int    `json:"pid,omitempty"`
	CWD    string `json:"cwd,omitempty"`
	Client string `json:"client,omitempty"`
}

// Record is one approval request. Spec is held as the raw JSON that was
// submitted, so an older record renders as the JSON that was approved
// rather than being reinterpreted by a newer struct where an unknown field
// silently defaults.
type Record struct {
	Schema  int             `json:"schema"`
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Spec    json.RawMessage `json:"spec"`
	Digest  string          `json:"digest"`
	Summary string          `json:"summary"`
	// Requester is self-reported provenance; see Requester.
	Requester Requester `json:"requester"`
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
	Decided   time.Time `json:"decided,omitempty"`
	DecidedBy string    `json:"decided_by,omitempty"`
	// DenyReason travels back to the agent verbatim.
	DenyReason string `json:"deny_reason,omitempty"`
	// ApprovalExpires is when a yes stops being startable.
	ApprovalExpires time.Time `json:"approval_expires,omitempty"`
	// Consumed is when the yes was spent by a start.
	Consumed time.Time `json:"consumed,omitempty"`
}

// Store is the on-disk queue. Every mutation runs under a flock on
// queue.lock (the idiom from internal/session/liveness.go), and every read
// first sweeps expired records — lazily, no timer.
type Store struct {
	dir string
	now func() time.Time
}

// DefaultDir is where the queue lives for this user.
func DefaultDir() (string, error) {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfg, "runanywhere", "approvals"), nil
}

// Open opens (creating if absent) the store at dir; "" means DefaultDir.
// It refuses a directory whose mode is wider than 0700 or whose owner is
// not this uid — the same spirit as install.sh verifying the entitlement
// after the copy: an artifact that no longer has the property it exists
// for is an error, not a shrug.
func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("approval queue %s is mode %o — other users could write approvals into it; run: chmod 700 %s", dir, fi.Mode().Perm(), dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return nil, fmt.Errorf("approval queue %s is owned by uid %d, not this user — refusing to trust its records", dir, st.Uid)
	}
	return &Store{dir: dir, now: time.Now}, nil
}

func (s *Store) lockPath() string            { return filepath.Join(s.dir, "queue.lock") }
func (s *Store) recordPath(id string) string { return filepath.Join(s.dir, id+".json") }

// withLock runs fn holding the queue's flock. The lock serialises
// mutations across processes; the kernel drops it however we die.
func (s *Store) withLock(fn func() error) error {
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func (s *Store) writeRecord(rec *Record) error {
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.recordPath(rec.ID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.recordPath(rec.ID))
}

func (s *Store) readRecord(id string) (*Record, error) {
	b, err := os.ReadFile(s.recordPath(id))
	if err != nil {
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("approval %s: corrupt record: %w", id, err)
	}
	return &rec, nil
}

// sweepLocked expires what has aged out. Called under the lock by every
// operation; records past their TTL transition rather than vanish, so the
// history of what was asked stays readable.
func (s *Store) sweepLocked() error {
	recs, err := s.listLocked()
	if err != nil {
		return err
	}
	now := s.now()
	for i := range recs {
		rec := &recs[i]
		switch {
		case rec.Status == StatusPending && now.After(rec.ExpiresAt):
			rec.Status = StatusExpired
		case rec.Status == StatusApproved && now.After(rec.ApprovalExpires):
			rec.Status = StatusExpired
		default:
			continue
		}
		if err := s.writeRecord(rec); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) listLocked() ([]Record, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		rec, err := s.readRecord(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue // a corrupt record is not this call's problem
		}
		recs = append(recs, *rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Created.Before(recs[j].Created) })
	return recs, nil
}

// Request files a new pending request and returns it. Past MaxPending it
// REFUSES, naming the oldest pending request so a human can see what is
// jamming the queue.
func (s *Store) Request(kind string, spec json.RawMessage, digest, summary string, req Requester) (*Record, error) {
	var out *Record
	err := s.withLock(func() error {
		if err := s.sweepLocked(); err != nil {
			return err
		}
		recs, err := s.listLocked()
		if err != nil {
			return err
		}
		pending := 0
		var oldest *Record
		for i := range recs {
			if recs[i].Status == StatusPending {
				pending++
				if oldest == nil {
					oldest = &recs[i]
				}
			}
		}
		if pending >= MaxPending {
			return fmt.Errorf("the approval queue already holds %d pending requests — flooding it buries the one that matters. The oldest is %s (%q, raised %s); a human should decide or cancel some before more are raised",
				pending, oldest.ID, firstLine(oldest.Summary), oldest.Created.Format(time.RFC3339))
		}
		now := s.now()
		rec := &Record{
			Schema:    1,
			ID:        newID(),
			Kind:      kind,
			Spec:      spec,
			Digest:    digest,
			Summary:   summary,
			Requester: req,
			Created:   now,
			ExpiresAt: now.Add(DefaultRequestTTL),
			Status:    StatusPending,
		}
		if err := s.writeRecord(rec); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Get returns one record (after a sweep, so its status is current).
func (s *Store) Get(id string) (*Record, error) {
	var out *Record
	err := s.withLock(func() error {
		if err := s.sweepLocked(); err != nil {
			return err
		}
		rec, err := s.readRecord(id)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no approval request %q", id)
		}
		if err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// List returns every record, oldest first.
func (s *Store) List() ([]Record, error) {
	var out []Record
	err := s.withLock(func() error {
		if err := s.sweepLocked(); err != nil {
			return err
		}
		recs, err := s.listLocked()
		if err != nil {
			return err
		}
		out = recs
		return nil
	})
	return out, err
}

// Decide records a human's yes or no on a pending request. A yes gets the
// shorter approval TTL — it is a startable window, not a standing grant.
func (s *Store) Decide(id string, approve bool, decidedBy, denyReason string) (*Record, error) {
	var out *Record
	err := s.withLock(func() error {
		if err := s.sweepLocked(); err != nil {
			return err
		}
		rec, err := s.readRecord(id)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no approval request %q", id)
		}
		if err != nil {
			return err
		}
		if rec.Status != StatusPending {
			return fmt.Errorf("approval %s is %s, not pending — a decision can only be made once", id, rec.Status)
		}
		now := s.now()
		rec.Decided = now
		rec.DecidedBy = decidedBy
		if approve {
			rec.Status = StatusApproved
			rec.ApprovalExpires = now.Add(DefaultApprovalTTL)
		} else {
			rec.Status = StatusDenied
			rec.DenyReason = denyReason
		}
		if err := s.writeRecord(rec); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Cancel withdraws a pending request — the requester changed its mind.
func (s *Store) Cancel(id string) (*Record, error) {
	var out *Record
	err := s.withLock(func() error {
		rec, err := s.readRecord(id)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no approval request %q", id)
		}
		if err != nil {
			return err
		}
		if rec.Status != StatusPending {
			return fmt.Errorf("approval %s is %s, not pending — only a pending request can be canceled", id, rec.Status)
		}
		rec.Status = StatusCanceled
		rec.Decided = s.now()
		if err := s.writeRecord(rec); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Consume spends the approval for exactly this policy: digest AND summary,
// byte-compared. The digest deliberately excludes Idle, MaxAge and usually
// Runtime, so digest equality alone would let a box boot with a 30-minute
// idle timeout under a summary the human read as "no timeout" — the
// makeSessionPreflight bug class, recreated in the record path. Comparing
// the summary closes it by construction.
//
// The record is spent HERE, before the caller spawns anything, so a
// boot-crash loop cannot replay one yes.
func (s *Store) Consume(digest, summary string) error {
	return s.withLock(func() error {
		if err := s.sweepLocked(); err != nil {
			return err
		}
		recs, err := s.listLocked()
		if err != nil {
			return err
		}
		// The verdict for the human-facing error: the best-matching record
		// when no spendable one exists.
		var verdict *Record
		for i := range recs {
			rec := &recs[i]
			if rec.Digest != digest {
				continue
			}
			if rec.Status == StatusApproved && rec.Summary == summary {
				rec.Status = StatusConsumed
				rec.Consumed = s.now()
				return s.writeRecord(rec)
			}
			if verdict == nil || rec.Created.After(verdict.Created) {
				verdict = rec
			}
		}
		switch {
		case verdict == nil:
			return fmt.Errorf("no approval found for this exact policy — request one with `runanywhere sandbox approval request` and wait for a human to approve it in the RunAnywhere window")
		case verdict.Status == StatusApproved && verdict.Summary != summary:
			// Same digest, different summary: the screen the human read is
			// not the screen this policy renders. Refuse loudly.
			return fmt.Errorf("approval %s matches this policy's digest but not its summary — the summary the human approved is not the one this start would enforce (an idle timeout or runtime differs). Request approval again", verdict.ID)
		case verdict.Status == StatusDenied:
			reason := verdict.DenyReason
			if reason == "" {
				reason = "(no reason given)"
			}
			return fmt.Errorf("approval %s was DENIED: %s — do NOT raise the same policy again; ask the human what to change", verdict.ID, reason)
		case verdict.Status == StatusPending:
			return fmt.Errorf("approval %s is still pending — a human has not decided yet", verdict.ID)
		case verdict.Status == StatusConsumed:
			return fmt.Errorf("approval %s was already spent by an earlier start — one yes boots one session; request approval again", verdict.ID)
		default: // expired, canceled
			return fmt.Errorf("approval %s is %s — request approval again (the human may not have the RunAnywhere window open)", verdict.ID, verdict.Status)
		}
	})
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("approval queue: crypto/rand failed: %v", err))
	}
	return "apr-" + hex.EncodeToString(b)
}
