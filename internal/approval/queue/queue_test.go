package queue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir() + "/approvals")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(t *testing.T, s *Store, summary string) *Record {
	t.Helper()
	rec, err := s.Request(KindStart, json.RawMessage(`{"name":"work"}`), "sha256:d1", summary, Requester{PID: 42, Client: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestRequestDecideConsume(t *testing.T) {
	s := testStore(t)
	rec := request(t, s, "the summary")

	got, err := s.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPending || got.Requester.PID != 42 {
		t.Fatalf("record = %+v", got)
	}

	// Consume before a decision: still pending.
	if err := s.Consume("sha256:d1", "the summary"); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("consume of pending = %v", err)
	}

	if _, err := s.Decide(rec.ID, true, "gui", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Consume("sha256:d1", "the summary"); err != nil {
		t.Fatalf("consume of approved: %v", err)
	}

	// One yes boots one session: the second consume is refused as spent.
	err = s.Consume("sha256:d1", "the summary")
	if err == nil || !strings.Contains(err.Error(), "spent") {
		t.Fatalf("replay = %v", err)
	}
}

// TestConsumeComparesSummaryNotJustDigest: the digest excludes Idle and
// MaxAge, so digest equality alone would boot a box with a 30-minute
// timeout under a summary the human read as "no timeout".
func TestConsumeComparesSummaryNotJustDigest(t *testing.T) {
	s := testStore(t)
	rec := request(t, s, "Idle no timeout")
	if _, err := s.Decide(rec.ID, true, "gui", ""); err != nil {
		t.Fatal(err)
	}
	err := s.Consume("sha256:d1", "Idle stops after 30m")
	if err == nil || !strings.Contains(err.Error(), "summary") {
		t.Fatalf("summary drift = %v", err)
	}
	// The mismatch must not have spent the record.
	if err := s.Consume("sha256:d1", "Idle no timeout"); err != nil {
		t.Fatalf("matching consume after drift attempt: %v", err)
	}
}

func TestDenyCarriesReasonToConsume(t *testing.T) {
	s := testStore(t)
	rec := request(t, s, "the summary")
	if _, err := s.Decide(rec.ID, false, "gui", "too many hosts"); err != nil {
		t.Fatal(err)
	}
	err := s.Consume("sha256:d1", "the summary")
	if err == nil || !strings.Contains(err.Error(), "too many hosts") || !strings.Contains(err.Error(), "do NOT raise the same policy again") {
		t.Fatalf("denied consume = %v", err)
	}
}

func TestApprovalExpires(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	rec := request(t, s, "the summary")
	if _, err := s.Decide(rec.ID, true, "gui", ""); err != nil {
		t.Fatal(err)
	}
	// A yes that sits around is not a standing grant.
	now = now.Add(DefaultApprovalTTL + time.Second)
	err := s.Consume("sha256:d1", "the summary")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired consume = %v", err)
	}
}

func TestPendingRequestExpires(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	rec := request(t, s, "the summary")
	now = now.Add(DefaultRequestTTL + time.Second)
	got, err := s.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired {
		t.Fatalf("status = %s, want expired", got.Status)
	}
}

func TestDecisionIsOnce(t *testing.T) {
	s := testStore(t)
	rec := request(t, s, "the summary")
	if _, err := s.Decide(rec.ID, false, "gui", "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(rec.ID, true, "gui", ""); err == nil {
		t.Fatal("a denied record was re-decided to approved")
	}
}

func TestCancel(t *testing.T) {
	s := testStore(t)
	rec := request(t, s, "the summary")
	if _, err := s.Cancel(rec.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(rec.ID)
	if got.Status != StatusCanceled {
		t.Fatalf("status = %s", got.Status)
	}
	if _, err := s.Cancel(rec.ID); err == nil {
		t.Fatal("cancel of a canceled record succeeded")
	}
}

// TestPendingCapRefusesNamingOldest: flooding is an attack on human
// attention; the cap refuses rather than rotates, and names what is
// jamming the queue.
func TestPendingCapRefusesNamingOldest(t *testing.T) {
	s := testStore(t)
	var oldest *Record
	for i := 0; i < MaxPending; i++ {
		rec, err := s.Request(KindStart, json.RawMessage(`{}`), fmt.Sprintf("sha256:%d", i), fmt.Sprintf("summary %d", i), Requester{})
		if err != nil {
			t.Fatal(err)
		}
		if oldest == nil {
			oldest = rec
		}
	}
	_, err := s.Request(KindStart, json.RawMessage(`{}`), "sha256:x", "one too many", Requester{})
	if err == nil {
		t.Fatal("33rd pending request accepted")
	}
	if !strings.Contains(err.Error(), oldest.ID) {
		t.Errorf("refusal does not name the oldest pending request: %v", err)
	}
}

func TestOpenRefusesWideDirAndRecordModes(t *testing.T) {
	dir := t.TempDir() + "/approvals"
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open accepted a world-readable queue dir")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Record files are 0600.
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := request(t, s, "x")
	fi, err := os.Stat(s.recordPath(rec.ID))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("record mode = %o, want 0600", fi.Mode().Perm())
	}
}

func TestSpecStaysRawJSON(t *testing.T) {
	s := testStore(t)
	raw := `{"name":"work","future_field_this_binary_does_not_know":true}`
	rec, err := s.Request(KindStart, json.RawMessage(raw), "sha256:d", "summary", Requester{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The round trip may re-indent (whitespace belongs to the file format)
	// but must not reinterpret: an unknown field survives verbatim, which a
	// decode into this binary's Spec struct would silently drop.
	var a, b bytes.Buffer
	if err := json.Compact(&a, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&b, got.Spec); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Errorf("spec was reinterpreted:\n got  %s\n want %s", b.String(), a.String())
	}
}
