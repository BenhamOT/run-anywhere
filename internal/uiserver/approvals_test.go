package uiserver

// M5 tests: the approval pane's server half — the list, the nonce gate,
// and the decision round trip against a real queue store.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"runanywhere/internal/approval/queue"
)

func approvalFixture(t *testing.T) (*Server, string, *queue.Store, *queue.Record) {
	t.Helper()
	s, hp := newTestServerAt(t, shortRoot(t))
	s.approvalDir = t.TempDir() + "/approvals"
	store, err := queue.Open(s.approvalDir)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.Request(queue.KindStart, json.RawMessage(`{"name":"work","allow_hosts":["example.com"]}`),
		"sha256:d1", "Sandbox session \"work\" wants:\n  Network example.com", queue.Requester{PID: 7, Client: "cli"})
	if err != nil {
		t.Fatal(err)
	}
	return s, hp, store, rec
}

func TestApprovalsListAndNonce(t *testing.T) {
	s, hp, _, rec := approvalFixture(t)
	var view approvalsView
	if code := getJSON(t, s, hp, "/api/approvals", &view); code != http.StatusOK {
		t.Fatalf("approvals: %d", code)
	}
	if len(view.Approvals) != 1 || view.Approvals[0].ID != rec.ID {
		t.Fatalf("approvals = %+v", view.Approvals)
	}
	if view.Nonce == "" {
		t.Fatal("no decision nonce")
	}
	if view.Approvals[0].Requester.Client != "cli" {
		t.Error("requester provenance missing")
	}
}

// TestDecisionRequiresNonce: the guard's token is not enough for a
// decision — forwarded guest ports put sandbox-authored pages on the
// user's localhost, and the in-memory nonce is the hop those pages cannot
// make.
func TestDecisionRequiresNonce(t *testing.T) {
	s, hp, store, rec := approvalFixture(t)
	body := fmt.Sprintf(`{"decision":"approve","nonce":%q}`, "wrong")
	var apiErr apiError
	if code := postJSON(t, s, hp, "/api/approvals/"+rec.ID+"/decision", body, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("wrong nonce: %d, want 400", code)
	}
	got, err := store.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != queue.StatusPending {
		t.Fatalf("a wrong nonce decided the record: %s", got.Status)
	}
	// No nonce has been minted yet in this server (no GET) — the same 400.
	if code := postJSON(t, s, hp, "/api/approvals/"+rec.ID+"/decision", `{"decision":"approve","nonce":""}`, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("empty nonce: %d, want 400", code)
	}
}

func TestDecisionRoundTrip(t *testing.T) {
	s, hp, store, rec := approvalFixture(t)
	var view approvalsView
	getJSON(t, s, hp, "/api/approvals", &view)

	body := fmt.Sprintf(`{"decision":"approve","nonce":%q}`, view.Nonce)
	var decided queue.Record
	if code := postJSON(t, s, hp, "/api/approvals/"+rec.ID+"/decision", body, &decided); code != http.StatusOK {
		t.Fatalf("decision: %d", code)
	}
	if decided.Status != queue.StatusApproved || decided.DecidedBy != "gui" {
		t.Fatalf("decided = %+v", decided)
	}
	// The record is genuinely consumable now.
	if err := store.Consume("sha256:d1", rec.Summary); err != nil {
		t.Fatalf("consume after GUI approve: %v", err)
	}

	// The nonce was spent by the decision; a second decision with it fails
	// before touching the store.
	var apiErr apiError
	if code := postJSON(t, s, hp, "/api/approvals/"+rec.ID+"/decision", body, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("replayed nonce: %d, want 400", code)
	}
}

func TestDenyCarriesReason(t *testing.T) {
	s, hp, store, rec := approvalFixture(t)
	var view approvalsView
	getJSON(t, s, hp, "/api/approvals", &view)
	body := fmt.Sprintf(`{"decision":"deny","deny_reason":"wrong repo","nonce":%q}`, view.Nonce)
	if code := postJSON(t, s, hp, "/api/approvals/"+rec.ID+"/decision", body, nil); code != http.StatusOK {
		t.Fatalf("deny: %d", code)
	}
	got, err := store.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != queue.StatusDenied || got.DenyReason != "wrong repo" {
		t.Fatalf("denied = %+v", got)
	}
}

// TestApprovalSummaryNeverRenderedAsHTML pins the frontend rules the plan
// sets for the approval pane: no markdown, no link auto-detection, labels
// from the UI with values from the record.
func TestApprovalPaneFrontendRules(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	code := stripJSComments(js)
	// The summary must land via textContent (el() does that); any use of
	// an anchor for record-supplied text in the approvals section would
	// be a phishing surface handed to the agent. Enforced coarsely: the
	// approvals rendering block exists and Enter-to-approve does not.
	if !strings.Contains(code, "renderApprovals") {
		t.Fatal("approvals pane missing from app.js")
	}
	if strings.Contains(code, "keydown-approve") {
		t.Fatal("Enter-to-approve crept in")
	}
}
