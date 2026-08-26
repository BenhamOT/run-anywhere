package uiserver

// Agent-composed policy proposals: the parsing and validation layer
// between Claude's text output and the two prefill surfaces (the
// new-sandbox form, the policy editor).
//
// The rule that makes an agent-composed policy legitimate in this window
// is the same one the MCP preflight flow already lives by: the composer
// and the approver must be different parties. An agent may PROPOSE a
// policy; only the human may approve one. So everything in this file
// produces DATA — a draft that prefills a form, a change request that
// prefills the editor — and nothing here applies anything. The ceremony
// that follows is unchanged: the human reads the server-rendered summary,
// and the server recomputes every digest from the spec it is about to
// apply.
//
// Validation happens here as well as at preview time, deliberately: a
// refusal belongs before the approval screen, and a proposal the preview
// would refuse is better refused in the transcript, where Claude's report
// sits next to the reason.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"runanywhere/internal/session"
	"runanywhere/internal/toolchain"
)

const (
	// specFenceTag and policyFenceTag mark the fenced blocks Claude is
	// instructed to emit. The tags are project-specific so ordinary code
	// fences in a report can never parse as a proposal.
	specFenceTag   = "ra-spec"
	policyFenceTag = "ra-policy-request"

	// proposalMaxBytes bounds one fenced block; a proposal lands on the
	// job record, which must stay small.
	proposalMaxBytes = 16 << 10
	// proposalMaxList bounds each list in a proposal. A request for 200
	// hosts is not a request a human can read, so it is refused rather
	// than truncated — silent truncation would show the human less than
	// the agent asked for.
	proposalMaxList = 64
	// proposalMaxText caps the free-text fields (reason, explanation).
	proposalMaxText = 2000
)

// extractFencedBlock finds the first fenced code block tagged tag and
// returns its body. The tag must be the whole info string of the fence, so
// a longer tag ("ra-spec-x") never matches a shorter one.
func extractFencedBlock(text, tag string) (string, bool) {
	marker := "```" + tag
	for rest := text; ; {
		i := strings.Index(rest, marker)
		if i < 0 {
			return "", false
		}
		rest = rest[i+len(marker):]
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			return "", false
		}
		if strings.TrimSpace(rest[:nl]) != "" {
			continue // a longer tag; keep looking
		}
		body := rest[nl+1:]
		j := strings.Index(body, "```")
		if j < 0 {
			return "", false
		}
		return strings.TrimSpace(body[:j]), true
	}
}

// strictDecode unmarshals one JSON object refusing unknown fields, so a
// proposal can never smuggle a field this file did not decide to accept.
func strictDecode(raw string, v any) error {
	if len(raw) > proposalMaxBytes {
		return fmt.Errorf("the block is %d bytes — larger than any real proposal", len(raw))
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// A second JSON value after the object would be silently ignored
	// otherwise, and "ignored" is the wrong answer for an approval input.
	if dec.More() {
		return errors.New("the block carries more than one JSON value")
	}
	return nil
}

func checkListLen(field string, n int) error {
	if n > proposalMaxList {
		return fmt.Errorf("%s lists %d entries — more than a human can review; the cap is %d", field, n, proposalMaxList)
	}
	return nil
}

// --- the compose draft (new sandbox) ------------------------------------

// specDraft is a compose job's result: a full draft policy plus Claude's
// explanation, carried to the browser as data. The draft prefills the
// new-sandbox form; the human edits, previews, and approves it through the
// unchanged M8 ceremony. Nothing boots from a draft.
type specDraft struct {
	Kind        string       `json:"kind"` // always "spec_draft"
	Explanation string       `json:"explanation,omitempty"`
	Spec        session.Spec `json:"spec"`
	// Process is the one managed process the draft proposes to start after
	// the boot — the reason the compose flow asks Claude to think about the
	// process FIRST is that its needs (packages, hosts, its port among the
	// forwarded ports) are what the policy exists to cover. It is not a
	// grant and stays out of the summary and the digest; it prefills the
	// form's process fields, the human edits them like any other, and the
	// create step starts it only after the approved policy has booted.
	Process *processDraft `json:"process,omitempty"`
	// Warnings are validation findings the human must see next to the
	// prefilled form — a dropped unknown runtime, a field the preview
	// will refuse. The draft is still delivered: the human fixes the form,
	// and the preview refuses whatever remains wrong.
	Warnings []string `json:"warnings,omitempty"`
}

// processDraft is a proposed managed process: the same three facts the
// manual process form takes.
type processDraft struct {
	Name      string `json:"name"`
	Command   string `json:"command"`
	ReadyPort int    `json:"ready_port,omitempty"`
}

// specDraftWire is what Claude's ra-spec block decodes into — strict, so
// an unexpected key is a parse error rather than a silent drop.
type specDraftWire struct {
	Explanation string        `json:"explanation"`
	Spec        session.Spec  `json:"spec"`
	Process     *processDraft `json:"process"`
}

// parseSpecDraft turns Claude's final text into a validated draft. A
// missing or malformed block is an error — a compose run that produced no
// draft has produced nothing.
func parseSpecDraft(text string) (*specDraft, error) {
	raw, ok := extractFencedBlock(text, specFenceTag)
	if !ok {
		return nil, errors.New("no ```" + specFenceTag + " block in the reply")
	}
	var wire specDraftWire
	if err := strictDecode(raw, &wire); err != nil {
		return nil, err
	}
	draft := &specDraft{
		Kind:        "spec_draft",
		Explanation: truncateRunes(strings.TrimSpace(wire.Explanation), proposalMaxText),
		Spec:        wire.Spec,
	}
	for _, c := range []struct {
		field string
		n     int
	}{
		{"packages", len(draft.Spec.Packages)},
		{"allow_hosts", len(draft.Spec.AllowHosts)},
		{"capabilities", len(draft.Spec.Capabilities)},
		{"forward_ports", len(draft.Spec.ForwardPorts)},
		{"secret_names", len(draft.Spec.SecretNames)},
		{"set_env", len(draft.Spec.SetEnv)},
	} {
		if err := checkListLen(c.field, c.n); err != nil {
			return nil, err
		}
	}
	// The name is the operator's to pick; a proposed one is kept only if
	// it would survive the form.
	if draft.Spec.Name != "" {
		if err := session.ValidateName(draft.Spec.Name); err != nil {
			draft.Warnings = append(draft.Warnings, "the proposed name was dropped: "+err.Error())
			draft.Spec.Name = ""
		}
	}
	// An unknown runtime would silently render as "(none)" in the form's
	// picker — worse than a stated drop.
	if draft.Spec.Runtime != "" {
		if _, err := toolchain.Lookup(draft.Spec.Runtime); err != nil {
			draft.Warnings = append(draft.Warnings, "the proposed runtime was dropped: "+err.Error())
			draft.Spec.Runtime = ""
		}
	}
	// Validate the rest with the real rules — the same ones the preview
	// enforces — via a scratch copy with a placeholder name. Success also
	// canonicalises hosts and capabilities in place, so the form prefills
	// with the spelling the digest will pin. Failure is a warning, not a
	// refusal: the human sees it next to the form and the preview refuses
	// whatever they leave unfixed.
	scratch := draft.Spec
	if scratch.Name == "" {
		scratch.Name = "draft"
	}
	if err := scratch.Validate(); err != nil {
		draft.Warnings = append(draft.Warnings, "the draft will not pass the preview as-is: "+err.Error())
	} else {
		scratch.Name = draft.Spec.Name
		draft.Spec = scratch
	}
	// The proposed process rides the draft only when the create step could
	// accept it as-is; anything else is dropped with its reason, and the
	// human types the process into the form themselves.
	if wire.Process != nil {
		p := *wire.Process
		p.Name = strings.TrimSpace(p.Name)
		p.Command = strings.TrimSpace(p.Command)
		switch {
		case p.Command == "":
			draft.Warnings = append(draft.Warnings, "the proposed process was dropped: it has no command")
		case len(p.Command) > proposalMaxText:
			draft.Warnings = append(draft.Warnings, "the proposed process was dropped: its command is longer than any real command line")
		case session.ValidateProcessName(p.Name) != nil:
			draft.Warnings = append(draft.Warnings, "the proposed process was dropped: "+session.ValidateProcessName(p.Name).Error())
		case p.ReadyPort < 0 || p.ReadyPort > 65535:
			draft.Warnings = append(draft.Warnings, "the proposed process was dropped: its ready port is not a port number")
		default:
			draft.Process = &p
			// The one cross-check a human cannot be expected to make: a
			// process port the policy does not forward runs fine and is
			// unreachable from this machine — the exact failure the process
			// field exists to prevent.
			if p.ReadyPort > 0 && !containsInt(draft.Spec.ForwardPorts, p.ReadyPort) {
				draft.Warnings = append(draft.Warnings,
					fmt.Sprintf("the process listens on port %d, but the draft does not forward that port — add it to the forwarded ports if this machine must reach it", p.ReadyPort))
			}
		}
	}
	return draft, nil
}

func containsInt(xs []int, n int) bool {
	for _, x := range xs {
		if x == n {
			return true
		}
	}
	return false
}

// --- the policy-change request (existing sandbox) ------------------------

// policyChangeRequest is an assist job's optional result: Claude hit the
// approved policy's edge and says what the operator's instructions need.
// It is additive only — an assist run has no business narrowing anything —
// and it changes NOTHING by itself: the browser offers to open the policy
// editor prefilled with Merged, and the unchanged M4 ceremony (diff,
// verbatim RenderUpdate, typed name, server-recomputed UpdateDigest) is
// the only path by which any of it takes effect.
type policyChangeRequest struct {
	Kind            string   `json:"kind"` // always "policy_request"
	Reason          string   `json:"reason"`
	AddHosts        []string `json:"add_hosts,omitempty"`
	AddPackages     []string `json:"add_packages,omitempty"`
	AddRegistries   bool     `json:"add_registries,omitempty"`
	AddForwardPorts []int    `json:"add_forward_ports,omitempty"`
	AddSecretNames  []string `json:"add_secret_names,omitempty"`
	// Merged is the box's current spec with the additions folded in —
	// computed and validated HERE, so the editor prefills exactly what was
	// validated and the browser holds no merge logic of its own.
	Merged session.Spec `json:"merged"`
}

type policyChangeWire struct {
	Reason          string   `json:"reason"`
	AddHosts        []string `json:"add_hosts"`
	AddPackages     []string `json:"add_packages"`
	AddRegistries   bool     `json:"add_registries"`
	AddForwardPorts []int    `json:"add_forward_ports"`
	AddSecretNames  []string `json:"add_secret_names"`
}

// parsePolicyChangeRequest looks for a ra-policy-request block in Claude's
// final text. No block means no request (nil, nil) — most assist runs end
// without one. A block that parses but fails validation is an error: a
// request the editor would refuse must be refused here, in the transcript,
// where the reason lands next to Claude's report.
func parsePolicyChangeRequest(text string, current session.Spec) (*policyChangeRequest, error) {
	raw, ok := extractFencedBlock(text, policyFenceTag)
	if !ok {
		return nil, nil
	}
	var wire policyChangeWire
	if err := strictDecode(raw, &wire); err != nil {
		return nil, err
	}
	req := &policyChangeRequest{
		Kind:            "policy_request",
		Reason:          truncateRunes(strings.TrimSpace(wire.Reason), proposalMaxText),
		AddHosts:        wire.AddHosts,
		AddPackages:     wire.AddPackages,
		AddRegistries:   wire.AddRegistries && !current.AllowRegistries,
		AddForwardPorts: wire.AddForwardPorts,
		AddSecretNames:  wire.AddSecretNames,
	}
	for _, c := range []struct {
		field string
		n     int
	}{
		{"add_hosts", len(req.AddHosts)},
		{"add_packages", len(req.AddPackages)},
		{"add_forward_ports", len(req.AddForwardPorts)},
		{"add_secret_names", len(req.AddSecretNames)},
	} {
		if err := checkListLen(c.field, c.n); err != nil {
			return nil, err
		}
	}
	merged := current
	merged.AllowHosts = unionStrings(current.AllowHosts, req.AddHosts)
	merged.Packages = unionStrings(current.Packages, req.AddPackages)
	merged.SecretNames = unionStrings(current.SecretNames, req.AddSecretNames)
	merged.ForwardPorts = unionInts(current.ForwardPorts, req.AddForwardPorts)
	merged.AllowRegistries = current.AllowRegistries || wire.AddRegistries
	// The current spec already passed Validate, so a failure here is the
	// additions' fault — a wildcard host, a package name outside the
	// alphabet, a port out of range, a secret name that cannot render.
	if err := merged.Validate(); err != nil {
		return nil, err
	}
	if merged.Digest() == current.Digest() {
		return nil, errors.New("the request adds nothing the policy does not already grant")
	}
	req.Merged = merged
	return req, nil
}

// unionStrings appends the entries of add that a is missing, preserving
// order. nil in, nil out — the digest is JSON, where null and [] differ.
func unionStrings(a, add []string) []string {
	out := append([]string(nil), a...)
	for _, s := range add {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		seen := false
		for _, have := range out {
			if have == s {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func unionInts(a, add []int) []int {
	out := append([]int(nil), a...)
	for _, n := range add {
		seen := false
		for _, have := range out {
			if have == n {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
