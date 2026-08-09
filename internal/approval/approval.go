// Package approval renders the machine-readable half of the approval flow:
// a session policy's summary, its digest, and the exact command that boots
// (or updates to) the policy just described. The CLI's `sandbox preflight`
// and `sandbox update --dry-run` print these; the UI server serves them.
//
// The types here are JSON API — `preflight --json` output that agents parse
// — so field tags rename with the same care as session.Spec's.
package approval

import (
	"sort"
	"strconv"
	"strings"

	"runanywhere/internal/session"
)

// Preflight is the JSON counterpart of Spec.Render — same facts, plus the
// digest `start --approved` checks.
type Preflight struct {
	Spec   session.Spec `json:"spec"`
	Digest string       `json:"digest"`
	// ZeroGrant means the policy asks for nothing approvable, so
	// StartCommand needs no --approved digest.
	ZeroGrant bool   `json:"zero_grant"`
	Summary   string `json:"summary"`
	// StartCommand boots the session after approval, no terminal needed.
	StartCommand string `json:"start_command"`
	// ApprovalRequired and ApprovalMode say how a start of this policy
	// gets its yes ON THIS MACHINE: "none" (zero-grant), "digest" (a human
	// approves the summary wherever the agent shows it), or "gui" (a
	// `sandbox approval request` decided in the RunAnywhere window —
	// approval.require_gui is set). They exist so an agent learns which
	// flow it is in from preflight output, as one rule rather than a
	// guess. Filled by WithApprovalMode, not Make: Make is pure, and this
	// reads machine configuration.
	ApprovalRequired bool   `json:"approval_required"`
	ApprovalMode     string `json:"approval_mode,omitempty"`
}

// WithApprovalMode fills the two machine-dependent fields; requireGUI is
// queue.RequireGUI() at the surface that has a machine to ask.
func (p Preflight) WithApprovalMode(requireGUI bool) Preflight {
	p.ApprovalRequired = !p.ZeroGrant
	switch {
	case !p.ApprovalRequired:
		p.ApprovalMode = "none"
	case requireGUI:
		p.ApprovalMode = "gui"
	default:
		p.ApprovalMode = "digest"
	}
	return p
}

// sortedKeys gives a map's keys in a stable order, so anything rendered from
// a map reads the same on every run.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Make renders the approval summary, its digest, and the command that boots
// exactly the session just described.
//
// "Exactly" is the whole job. The command is built as an argv and quoted on
// the way out (session.ShellCommand), because a repo dir or a --setenv value
// may contain spaces; and it must carry every flag the summary reflects, not
// only the grant-bearing ones. Those are separate failure modes and both have
// bitten: omitting a non-grant knob like --idle boots a session that stops
// itself after 30m when the human just read "no timeout", and omitting
// --setenv — which IS in the digest, though it is not a grant and not in
// ZeroGrant — prints a command whose own --approved value it cannot produce,
// so start refuses outright.
//
// The rule: a flag belongs here if it can change what Render() says or what
// Digest() covers. Adding a spec field means asking both questions.
func Make(spec session.Spec) Preflight {
	argv := []string{"runanywhere", "sandbox", "start", "--name", spec.Name}
	add := func(words ...string) { argv = append(argv, words...) }

	if len(spec.AllowHosts) > 0 {
		add("--allow", strings.Join(spec.AllowHosts, ","))
	}
	if spec.AllowRegistries {
		add("--registries")
	}
	if spec.Runtime != "" {
		add("--runtime", spec.Runtime)
	}
	for _, p := range spec.Packages {
		add("--pkg", p)
	}
	for _, c := range spec.Capabilities {
		add("--capability", c)
	}
	if spec.Persist {
		add("--persist")
	}
	for _, p := range spec.ForwardPorts {
		add("--forward", strconv.Itoa(p))
	}
	for _, s := range spec.SecretNames {
		add("--secret", s)
	}
	// Sorted, because Go map order is random and a command line that
	// reshuffles between two runs of the same preflight looks to a human
	// like the policy moved. Render sorts these keys for the same reason.
	for _, k := range sortedKeys(spec.SetEnv) {
		add("--setenv", k+"="+spec.SetEnv[k])
	}
	// The lifecycle knobs grant nothing and stay out of the digest, but they
	// are on the approval screen, so a command that drops them describes one
	// session and boots another. Emitted only when they differ from the
	// default, so the common case stays short.
	if idle := spec.Idle(); idle != session.DefaultIdle {
		add("--idle", idle.String())
	}
	if maxAge := spec.MaxAge(); maxAge > 0 {
		add("--max-age", maxAge.String())
	}
	// Zero-grant specs need no digest on start; everything else does.
	if !spec.ZeroGrant() {
		add("--approved=" + spec.Digest())
	}
	if spec.RepoDir != "" {
		add(spec.RepoDir)
	}
	cmd := session.ShellCommand(argv)
	return Preflight{
		Spec:         spec,
		Digest:       spec.Digest(),
		ZeroGrant:    spec.ZeroGrant(),
		Summary:      spec.Render(),
		StartCommand: cmd,
	}
}

// UpdatePreflight is the JSON counterpart of Spec.RenderUpdate — the same
// facts, plus the transition digest `update --approved` checks.
type UpdatePreflight struct {
	Session string       `json:"session"`
	From    session.Spec `json:"from"`
	To      session.Spec `json:"to"`
	// Changes is the diff a human is really approving; empty means the
	// policy is unchanged and there is nothing to do.
	Changes []session.SpecChange `json:"changes"`
	// Widens says whether any change gives the box reach it did not have.
	Widens bool `json:"widens"`
	// Digest is the transition digest, not a policy digest: it pins which box
	// is moving and where from, so an approval cannot be replayed elsewhere.
	Digest  string `json:"digest"`
	Summary string `json:"summary"`
	// UpdateCommand applies exactly the update just described.
	UpdateCommand string `json:"update_command"`
}

// MakeUpdate renders an update's approval summary, its transition digest,
// and the command that performs exactly the update just described.
//
// The command is a DELTA — only the flags that move — which is safe here in a
// way it would not be for `start`, because the transition digest folds in the
// digest of the policy being moved from. If the box changes under this command
// between being printed and being run, the delta would produce a different
// policy, and that is precisely what the digest then refuses.
//
// The rule from Make still applies within that: every flag that can change
// what the summary says or what the digest covers has to be here, or the
// printed command performs a different update than the one that was approved.
func MakeUpdate(prev, next session.Spec, procs []session.ManagedProcess) UpdatePreflight {
	argv := []string{"runanywhere", "sandbox", "update", next.Name}
	add := func(words ...string) { argv = append(argv, words...) }
	// An emitted flag replaces; an omitted one leaves the field alone. So a
	// field is emitted when it differs from what the box has now, and a field
	// that has become empty is emitted in the clearing form (`--flag=`) rather
	// than omitted, which would leave the old value in place.
	setOrClear := func(flag string, values []string, changed bool) {
		if !changed {
			return
		}
		if len(values) == 0 {
			add(flag + "=")
			return
		}
		for _, v := range values {
			add(flag, v)
		}
	}
	if !equalStrings(prev.AllowHosts, next.AllowHosts) {
		// --allow takes one comma-separated value, so the empty string is
		// already its clearing form.
		add("--allow", strings.Join(next.AllowHosts, ","))
	}
	if prev.AllowRegistries != next.AllowRegistries {
		add("--registries=" + strconv.FormatBool(next.AllowRegistries))
	}
	if prev.Runtime != next.Runtime {
		add("--runtime", next.Runtime)
	}
	setOrClear("--pkg", next.Packages, !equalStrings(prev.Packages, next.Packages))
	setOrClear("--capability", next.Capabilities, !equalStrings(prev.Capabilities, next.Capabilities))
	if prev.Persist != next.Persist {
		add("--persist=" + strconv.FormatBool(next.Persist))
	}
	setOrClear("--forward", portWords(next.ForwardPorts), !equalInts(prev.ForwardPorts, next.ForwardPorts))
	setOrClear("--secret", next.SecretNames, !equalStrings(prev.SecretNames, next.SecretNames))
	if !equalEnv(prev.SetEnv, next.SetEnv) {
		if len(next.SetEnv) == 0 {
			add("--setenv=")
		} else {
			// Sorted, for the same reason Make sorts: a command that
			// reshuffles between two runs reads as a policy that moved.
			for _, k := range sortedKeys(next.SetEnv) {
				add("--setenv", k+"="+next.SetEnv[k])
			}
		}
	}
	if prev.RepoDir != next.RepoDir {
		add("--repo", next.RepoDir)
	}
	// The lifecycle knobs grant nothing and stay out of the policy digest, but
	// they are on the approval screen and inside the transition digest's `to`
	// policy, so they belong here too.
	if prev.Idle() != next.Idle() {
		add("--idle", next.Idle().String())
	}
	if prev.MaxAge() != next.MaxAge() {
		add("--max-age", next.MaxAge().String())
	}
	add("--approved=" + next.UpdateDigest(prev))

	changes := session.DiffSpecs(prev, next)
	return UpdatePreflight{
		Session:       next.Name,
		From:          prev,
		To:            next,
		Changes:       changes,
		Widens:        session.Widens(changes),
		Digest:        next.UpdateDigest(prev),
		Summary:       next.RenderUpdate(prev, procs),
		UpdateCommand: session.ShellCommand(argv),
	}
}

// portWords renders forwarded ports as flag arguments.
func portWords(ports []int) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalEnv(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
