package uiserver

// The approval queue's GUI: the window an agent cannot compose into. The
// pane displays and decides; it never composes one of these requests —
// they come only from `sandbox approval request` and the MCP
// request_approval tool. (The M8 composer writes a record of its own when
// approval.require_gui is set, for a policy the human wrote in this
// window and approved here — see ops.go's recordGUIApproval. That is a
// human's own policy, not an agent's proposal, and it never appears in
// this pane awaiting a decision.)
//
// What this buys, stated honestly (docs/approval.md carries the full
// version): a summary rendered here cannot be paraphrased, truncated or
// buried by the agent that raised it; the human's absence becomes
// detectable; there is a durable timestamped record; and a yes is
// single-use with a TTL. It does NOT bind a hostile same-uid process —
// that process can write approval records directly. Evidence of human
// presence, never proof.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"runanywhere/internal/approval/queue"
)

func (s *Server) queueStore() (*queue.Store, error) {
	return queue.Open(s.approvalDir)
}

// approvalsView is GET /api/approvals: every record plus the decision
// nonce the next POST must echo.
type approvalsView struct {
	Approvals []queue.Record `json:"approvals"`
	Nonce     string         `json:"nonce"`
	Source    string         `json:"source"`
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	store, err := s.queueStore()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	recs, err := store.List()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	if recs == nil {
		recs = []queue.Record{}
	}
	writeJSON(w, http.StatusOK, approvalsView{
		Approvals: recs,
		Nonce:     s.currentDecisionNonce(),
		Source:    "disk",
	})
}

// currentDecisionNonce returns the nonce the next decision must carry,
// minting one if none is outstanding. It lives ONLY in server memory and
// in the page's JS variables — never in sessionStorage, never on disk —
// and it stays stable across the page's polling until a decision spends
// it: rotating per fetch would race the page's own refresh loop.
func (s *Server) currentDecisionNonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decisionNonce == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			panic("uiserver: crypto/rand failed")
		}
		s.decisionNonce = hex.EncodeToString(b)
	}
	return s.decisionNonce
}

func (s *Server) decisionNonceOK(got string) bool {
	s.mu.Lock()
	current := s.decisionNonce
	s.mu.Unlock()
	return current != "" && subtle.ConstantTimeCompare([]byte(got), []byte(current)) == 1
}

type decisionRequest struct {
	Decision   string `json:"decision"` // "approve" | "deny"
	DenyReason string `json:"deny_reason,omitempty"`
	Nonce      string `json:"nonce"`
}

// handleDecision is POST /api/approvals/{id}/decision — an
// approval-clicking API on localhost. Beyond the guard's Host/Origin/
// token/Content-Type gate, it demands the per-page nonce from the last
// GET /api/approvals. The RunAnywhere-specific reason this is not
// optional: RunAnywhere FORWARDS GUEST PORTS TO LOCALHOST, so sandboxed
// code can serve a page in the user's browser that POSTs to this GUI —
// a CSRF path from inside the sandbox to the approval surface. The nonce
// (held only in server memory and page JS) is the extra hop that page
// cannot make. Do not "simplify" it away; and name it accurately:
// well-executed obfuscation against a shell command, not a boundary
// against a process that can read our memory.
func (s *Server) handleDecision(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req decisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON: {\"decision\": ..., \"nonce\": ...}", Kind: "invalid", Source: "disk"})
		return
	}
	if !s.decisionNonceOK(req.Nonce) {
		writeAPIError(w, http.StatusBadRequest, apiError{
			Error:  "stale or missing decision nonce",
			Kind:   "invalid",
			Source: "disk",
			Hint:   "reload the approvals list and decide from the current page",
		})
		return
	}
	var approve bool
	switch req.Decision {
	case "approve":
		approve = true
	case "deny":
	default:
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "decision must be \"approve\" or \"deny\"", Kind: "invalid", Source: "disk"})
		return
	}
	store, err := s.queueStore()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	rec, err := store.Decide(id, approve, "gui", req.DenyReason)
	if err != nil {
		writeAPIError(w, http.StatusConflict, apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
		return
	}
	// The spent nonce is gone; the page refetches the list (and a fresh
	// nonce) after every decision.
	s.mu.Lock()
	s.decisionNonce = ""
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, rec)
}
