package uiserver

// Editing a box's policy — the GUI face of `sandbox update`.
//
// Why a GUI composer is legitimate here despite "the composer and the
// approver are the same surface": the digest machinery exists to protect
// the human from an AGENT's proposals. In this flow the human is the
// composer — they are unchecking a host on their own box, and there is no
// agent to be protected from. What the GUI must not do is skip the
// ceremony: it shows RenderUpdate verbatim, and it calls session.Update
// with the UpdateDigest derived from the spec it displayed — recomputed
// server-side, because a digest is a check, never an input to trust.

import (
	"context"
	"encoding/json"
	"net/http"

	"runanywhere/internal/approval"
	"runanywhere/internal/capability"
	"runanywhere/internal/egress/registry"
	"runanywhere/internal/session"
	"runanywhere/internal/toolchain"
)

// editView is what the edit form starts from: the current spec plus the
// pickers' vocabularies, so the form offers what this binary can actually
// provision and grant.
type editView struct {
	Spec         session.Spec `json:"spec"`
	Digest       string       `json:"digest"`
	Runtimes     []string     `json:"runtimes"`
	Capabilities []string     `json:"capabilities"`
	Managers     []string     `json:"package_managers"`
	// PersistLocked says the persist control must be disabled-on: dropping
	// it is refused by CheckUpdatable, and a control that cannot work is
	// shown disabled with its reason rather than failing after submission.
	PersistLocked bool   `json:"persist_locked"`
	PersistReason string `json:"persist_reason,omitempty"`
	Source        string `json:"source"`
}

func (s *Server) handleEdit(w http.ResponseWriter, r *http.Request, name string) {
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return
	}
	view := editView{
		Spec:         info.State.Spec,
		Digest:       info.State.Spec.Digest(),
		Runtimes:     toolchain.Names(),
		Capabilities: capability.Names(),
		Managers:     registry.Managers(),
		Source:       "disk",
	}
	if info.State.Spec.Persist {
		view.PersistLocked = true
		view.PersistReason = "an update cannot take persistence away — that would delete the disk on the next stop, which only `sandbox destroy` may do"
	}
	writeJSON(w, http.StatusOK, view)
}

// previewRequest carries the draft — the FULL destination policy, not a
// delta. The GUI form holds every field, so what it submits is what the
// human sees, and omission cannot silently revoke anything.
type previewRequest struct {
	Spec session.Spec `json:"spec"`
}

// previewView is the review step: the diff, the widening verdict, the
// summary a human approves, and the digest that pins this exact transition.
type previewView struct {
	Summary       string               `json:"summary"` // RenderUpdate, verbatim
	Changes       []session.SpecChange `json:"changes"`
	Widens        bool                 `json:"widens"`
	UpdateDigest  string               `json:"update_digest"`
	UpdateCommand string               `json:"update_command"`
	Source        string               `json:"source"`
}

// resolveDraft decodes and validates a submitted draft against the box it
// edits, returning the previous state and the validated next spec. Every
// refusal happens here, BEFORE anything is rendered or applied — a summary
// shown for a change that cannot happen has already spent the human's
// attention. Each refusal also goes into the request memory under verb, so
// a later assist run can explain what the editor would not accept.
func (s *Server) resolveDraft(w http.ResponseWriter, r *http.Request, name, verb string, spec session.Spec) (*session.Info, session.Spec, bool) {
	refuse := func(status int, e apiError) {
		s.recordRefusal(name, verb, e)
		writeAPIError(w, status, e)
	}
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return nil, session.Spec{}, false
	}
	if spec.Name != "" && spec.Name != name {
		refuse(http.StatusBadRequest, apiError{
			Error:  "a session cannot be renamed — the spec's name must match the box being edited",
			Kind:   "invalid",
			Source: "disk",
		})
		return nil, session.Spec{}, false
	}
	spec.Name = name
	normalizeSpec(&spec)
	// Validate refuses what no backend here can enforce — wildcard hosts
	// included, because a host the firewall cannot enforce is worse on an
	// approval screen than a failed start.
	if err := spec.Validate(); err != nil {
		refuse(http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
		return nil, session.Spec{}, false
	}
	if err := session.CheckUpdatable(&info.State, spec); err != nil {
		refuse(http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
		return nil, session.Spec{}, false
	}
	return &info, spec, true
}

// normalizeSpec nils out empty collections a JSON body decodes as
// empty-but-non-nil. The digest is JSON, where `[]` and `null` differ, so
// without this a form that submits `"packages": []` produces a digest the
// same policy spelled in Go (or reloaded from state.json, where omitempty
// drops the field) can never reproduce — and a persistent box updated that
// way would refuse its own resume. Same bug class as the CLI's
// new(stringList) lesson; Validate canonicalises hosts and capabilities,
// this covers the fields it does not.
func normalizeSpec(spec *session.Spec) {
	if len(spec.Packages) == 0 {
		spec.Packages = nil
	}
	if len(spec.AllowHosts) == 0 {
		spec.AllowHosts = nil
	}
	if len(spec.Capabilities) == 0 {
		spec.Capabilities = nil
	}
	if len(spec.ForwardPorts) == 0 {
		spec.ForwardPorts = nil
	}
	if len(spec.SecretNames) == 0 {
		spec.SecretNames = nil
	}
	if len(spec.SetEnv) == 0 {
		spec.SetEnv = nil
	}
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request, name string) {
	var req previewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON: {\"spec\": {...}}", Kind: "invalid", Source: "disk"})
		return
	}
	info, next, ok := s.resolveDraft(w, r, name, "update preview", req.Spec)
	if !ok {
		return
	}
	up := approval.MakeUpdate(info.State.Spec, next, info.State.Processes)
	writeJSON(w, http.StatusOK, previewView{
		Summary:       up.Summary,
		Changes:       up.Changes,
		Widens:        up.Widens,
		UpdateDigest:  up.Digest,
		UpdateCommand: up.UpdateCommand,
		Source:        "disk",
	})
}

// updateRequest is the apply step. UpdateDigest is the transition digest
// the preview displayed; the server recomputes it from the submitted spec
// and the box's CURRENT policy and refuses a mismatch, so an approval can
// neither be replayed against a box that has since moved nor apply a spec
// other than the one that was shown. There is no typed-name gate here: the
// digest already pins both the box and the transition (it covers session
// name + from + to), so a typed name adds friction and no check the digest
// does not make. The destroy route keeps its typed name — deleting a disk
// is the one verb with no digest that can protect it from a stale page.
type updateRequest struct {
	Spec         session.Spec `json:"spec"`
	UpdateDigest string       `json:"update_digest"`
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, name string) {
	var req updateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON: {\"spec\": {...}, \"update_digest\": ...}", Kind: "invalid", Source: "disk"})
		return
	}
	info, next, ok := s.resolveDraft(w, r, name, "update", req.Spec)
	if !ok {
		return
	}
	if want := next.UpdateDigest(info.State.Spec); req.UpdateDigest != want {
		e := apiError{
			Error:  "the update digest does not match this transition — either the draft or the box's policy changed since the preview",
			Kind:   "invalid",
			Source: "disk",
			Hint:   "preview the change again and re-approve what it shows",
		}
		s.recordRefusal(name, "update", e)
		writeAPIError(w, http.StatusConflict, e)
		return
	}
	s.startJob(w, name, "update", func(ctx context.Context) error {
		_, err := s.ops.Update(ctx, next)
		return err
	})
}
