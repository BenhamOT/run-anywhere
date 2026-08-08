package session

// Editing a box that already exists.
//
// A session's policy is fixed for the life of a BOOT, not for the life of an
// environment. That distinction is what makes an update possible at all, and
// it is also what constrains its shape: neither backend can re-apply an
// egress policy to a running instance (both latch the run-phase allowlist on
// the first run-phase command and never lift it), secrets are injected as env
// at Create, and the mount is chosen at Create. So a newly approved policy
// can only take effect on a fresh instance — an update takes the box down and
// brings it back, and there is deliberately no partial "apply what we can
// live" path, because a policy half in force is a policy nobody approved.
//
// The security question an update has to answer is the one `claim` refuses to
// answer implicitly: a persistent environment's disk is bound to the digest
// that created it, precisely so state written under one approved policy is
// never handed to a session approved under another. An update re-binds that
// disk on purpose. That is legitimate — a human asked for it — but only if
// the human is told what they are carrying forward, so RenderUpdate says it
// in as many words, and the approval token is a digest of the TRANSITION
// (UpdateDigest), not of the destination policy alone.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SpecChange is one field's worth of an update's diff — what a human is
// really approving, since the resulting policy on its own does not say what
// moved.
type SpecChange struct {
	// Field is the label the approval screen uses ("Network", "Packages").
	Field string `json:"field"`
	// Before and After are the rendered values, "" for absent.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Widens reports whether this change gives the sandbox reach it did not
	// have before: a host, a registry, a package, a capability, a secret, a
	// forwarded port, a host directory, or a disk that outlives the session.
	// It is what lets a caller say "this update only takes things away"
	// without re-deriving the grant rules.
	Widens bool `json:"widens"`
}

// DiffSpecs reports how next differs from prev, in the order the approval
// screen shows them. An empty result means the two policies are the same
// policy, whatever their spelling — the fields that are canonicalised in
// Validate are compared after canonicalisation, so re-spelling a host is not
// a change here any more than it is in the digest.
func DiffSpecs(prev, next Spec) []SpecChange {
	var out []SpecChange
	add := func(c SpecChange) {
		if c.Before != c.After {
			out = append(out, c)
		}
	}
	widens := func(before, after []string) bool { return len(added(before, after)) > 0 }

	add(SpecChange{Field: "Repo", Before: dirLabel(prev.RepoDir), After: dirLabel(next.RepoDir),
		Widens: next.RepoDir != "" && next.RepoDir != prev.RepoDir})
	add(SpecChange{Field: "Runtime", Before: prev.Runtime, After: next.Runtime})
	add(SpecChange{Field: "Packages", Before: joinList(prev.Packages), After: joinList(next.Packages),
		Widens: widens(prev.Packages, next.Packages)})
	add(SpecChange{Field: "Network", Before: joinList(prev.EffectiveHosts()), After: joinList(next.EffectiveHosts()),
		Widens: widens(prev.EffectiveHosts(), next.EffectiveHosts())})
	add(SpecChange{Field: "Installs", Before: onOff(prev.AllowRegistries), After: onOff(next.AllowRegistries),
		Widens: next.AllowRegistries && !prev.AllowRegistries})
	add(SpecChange{Field: "Capabilities", Before: joinList(prev.Capabilities), After: joinList(next.Capabilities),
		Widens: widens(prev.Capabilities, next.Capabilities)})
	add(SpecChange{Field: "Secrets", Before: joinList(prev.EffectiveSecretNames()), After: joinList(next.EffectiveSecretNames()),
		Widens: widens(prev.EffectiveSecretNames(), next.EffectiveSecretNames())})
	add(SpecChange{Field: "Ports", Before: joinPorts(prev.ForwardPorts), After: joinPorts(next.ForwardPorts),
		Widens: widens(portStrings(prev.ForwardPorts), portStrings(next.ForwardPorts))})
	add(SpecChange{Field: "Storage", Before: keptLabel(prev.Persist), After: keptLabel(next.Persist),
		Widens: next.Persist && !prev.Persist})
	add(SpecChange{Field: "Env", Before: envLabel(prev.SetEnv), After: envLabel(next.SetEnv)})
	add(SpecChange{Field: "Idle", Before: durLabel(prev.Idle()), After: durLabel(next.Idle())})
	add(SpecChange{Field: "Lifetime", Before: durLabel(prev.MaxAge()), After: durLabel(next.MaxAge())})
	return out
}

// Widens reports whether any change in a diff gives the sandbox reach it did
// not have. An update that only narrows still needs approval — it re-binds a
// disk written under the old policy — but a human reading the screen should
// be told which kind of change they are looking at.
func Widens(changes []SpecChange) bool {
	for _, c := range changes {
		if c.Widens {
			return true
		}
	}
	return false
}

// added returns the members of after that were not in before.
func added(before, after []string) []string {
	have := make(map[string]struct{}, len(before))
	for _, v := range before {
		have[v] = struct{}{}
	}
	var out []string
	for _, v := range after {
		if _, ok := have[v]; !ok {
			out = append(out, v)
		}
	}
	return out
}

func joinList(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return strings.Join(v, ", ")
}

func portStrings(p []int) []string {
	out := make([]string, len(p))
	for i, v := range p {
		out[i] = strconv.Itoa(v)
	}
	return out
}

func joinPorts(p []int) string { return joinList(portStrings(p)) }

func dirLabel(dir string) string {
	if dir == "" {
		return ""
	}
	return dir
}

func onOff(v bool) string {
	if v {
		return "allowed"
	}
	return ""
}

func keptLabel(persist bool) string {
	if persist {
		return "disk kept between runs"
	}
	return ""
}

func envLabel(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + env[k]
	}
	return strings.Join(parts, " ")
}

func durLabel(d time.Duration) string {
	if d <= 0 {
		return "no timeout"
	}
	return d.String()
}

// UpdateDigest fingerprints a policy TRANSITION, and is what `sandbox update
// --approved` checks. It is deliberately not the destination policy's own
// Digest, for two reasons.
//
// An update is an act on one specific box: what the human approved is "move
// THIS environment from the policy it has to that one", and the facts that
// make it approvable — a disk written under the old policy is being re-bound,
// processes recorded under it will run under the new one — are facts about the
// pair, not about the destination. So the session name and the previous
// policy's digest are both folded in, and an approval for updating one box
// cannot be replayed against another, nor against the same box after
// something else has already moved it.
//
// The environment's recorded State.Digest stays the plain policy digest
// (Spec.Digest), because that is what binds the disk and what `claim` checks
// on every subsequent boot. This is the token for the edit, not the binding.
func (s *Spec) UpdateDigest(prev Spec) string {
	payload := struct {
		Session string `json:"session"`
		From    string `json:"from"`
		To      string `json:"to"`
	}{s.Name, prev.Digest(), s.Digest()}
	b, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("session update digest: %v", err)) // plain data; cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// RenderUpdate is the approval summary for editing an existing box: what
// changes, what is carried forward from the box as it stands, and then the
// resulting policy in full.
//
// The diff comes first because it is the part a human can actually check —
// handed the resulting policy alone, nobody spots that one host appeared in a
// list of nine. The carried-forward section is the part they cannot see at
// all without being told: the disk, and the work already recorded to run on
// it.
//
// s is the new policy; prev is what the environment has now, and procs are
// the managed processes it has recorded.
func (s *Spec) RenderUpdate(prev Spec, procs []ManagedProcess) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	changes := DiffSpecs(prev, *s)
	kind := "environment"
	if !prev.Persist {
		kind = "session"
	}
	w("Sandbox %s %q — policy update", kind, s.Name)
	w("")

	if len(changes) == 0 {
		w("  Nothing changes — this policy is the one it already has.")
	} else {
		w("What changes:")
		w("")
		for _, c := range changes {
			switch {
			case c.Before == "":
				w("  + %-12s %s", c.Field, c.After)
			case c.After == "":
				w("  - %-12s none (was %s)", c.Field, c.Before)
			default:
				w("  ~ %-12s %s", c.Field, c.After)
				w("    %-12s (was %s)", "", c.Before)
			}
		}
		w("")
		if Widens(changes) {
			w("Lines marked + or ~ above let this box reach something it currently")
			w("cannot. Everything already inside it — code, packages, files written")
			w("by earlier commands — gets that reach the moment it restarts.")
		} else {
			w("This update takes reach away and adds none.")
		}
		w("")
	}

	// The half a human cannot see for themselves.
	w("Carried over from the box as it stands:")
	w("")
	// prev.Persist implies s.Persist: dropping persistence is refused outright
	// (checkUpdatable), because it would delete a disk that only `destroy` may.
	if prev.Persist {
		w("  Disk        KEPT. Everything written under the current policy stays,")
		w("              and the new policy re-attaches to it. RunAnywhere binds")
		w("              that disk to whichever policy you approve here.")
		if removed := removedPackages(prev, *s); len(removed) > 0 {
			// A shorter package list would otherwise read as a promise the disk
			// does not keep: nothing uninstalls anything.
			them, they := "them", "they stay"
			if len(removed) == 1 {
				them, they = "it", "it stays"
			}
			w("  Packages    %s dropped from the list — a future disk will not", strings.Join(removed, ", "))
			w("              have %s, but %s installed on THIS one.", them, they)
		}
	} else {
		w("  Box         rebuilt from scratch — its runtime and packages are")
		w("              installed again on the way up, and anything written")
		w("              outside /app is gone.")
		if s.Persist {
			w("              From this boot on its disk is kept, so that stops being")
			w("              true next time.")
		}
	}
	if prev.RepoDir == "" && s.RepoDir == "" {
		w("  Workspace   the folder at /app is kept exactly as it is — no host")
		w("              directory is shared, and this update does not touch it.")
	}
	if len(procs) > 0 {
		names := make([]string, 0, len(procs))
		auto := make([]string, 0, len(procs))
		for _, p := range procs {
			names = append(names, p.Name)
			if p.Autostart && !p.Stopped {
				auto = append(auto, p.Name)
			}
		}
		// Every recorded process is kept, but only the armed ones actually run
		// on this restart — saying otherwise about a stopped one would be a
		// claim about work that is not going to happen.
		w("  Processes   kept: %s", strings.Join(names, ", "))
		w("              Whenever they run, it is under the NEW policy.")
		if len(auto) > 0 {
			starts := "start"
			if len(auto) == 1 {
				starts = "starts"
			}
			w("              %s %s again on the restart this update performs,",
				strings.Join(auto, ", "), starts)
			w("              unattended.")
		}
	}
	w("")
	w("The resulting policy in full:")
	w("")
	// Indent the full policy so it reads as a quoted block rather than as
	// more of this screen: the point above is the change, and the point here
	// is the destination.
	for _, line := range strings.Split(strings.TrimRight(s.Render(), "\n"), "\n") {
		if line == "" {
			w("")
			continue
		}
		w("  │ %s", line)
	}
	w("")
	w("Approving this restarts the box: it stops, and comes back under the")
	w("policy above. Nothing written under the old policy is deleted.")
	return b.String()
}

// removedPackages are the packages the update drops from the declared list.
func removedPackages(prev, next Spec) []string { return added(next.Packages, prev.Packages) }

// UpdateOptions configures Update. As with Start, approval must already have
// happened: the UpdateDigest gate lives with the caller (CLI, MCP).
type UpdateOptions struct {
	Root string
	// Spec is the new policy in full. Its Name selects the box to edit.
	Spec Spec
	// SecretValues are the resolved values for the NEW policy's secret
	// names — a boot resolves them afresh, and an update may have added or
	// removed some.
	SecretValues map[string]string
	Progress     io.Writer
	Timeout      time.Duration
}

// Update re-approves an existing box under a new policy and restarts it under
// that policy.
//
// The restart is not an implementation detail that could be optimised away
// later: a backend's run-phase egress lockdown latches for the life of an
// instance, so a policy change and a fresh instance are the same event. What
// survives it is the box's durable bookkeeping — its guest disk if it is
// persistent, its workspace, its recorded processes and their autostart
// settings — and what does not is anything a boot rebuilds.
func Update(ctx context.Context, opts UpdateOptions) (*State, error) {
	spec := opts.Spec
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	prev, err := LoadState(opts.Root, spec.Name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no session named %q to update — `sandbox start` creates one, `sandbox list` shows what exists", spec.Name)
	}
	if err != nil {
		return nil, err
	}
	if err := CheckUpdatable(prev, spec); err != nil {
		return nil, err
	}

	// Down first, and all the way down: the new policy reaches the guest
	// only through a fresh instance. The dir is kept whatever this session
	// is, because the update is about to boot from it again — that is the
	// one case where an ephemeral session parks instead of vanishing.
	if prev.Alive(opts.Root) {
		if err := stopKeeping(ctx, opts.Root, spec.Name); err != nil {
			return nil, fmt.Errorf("stopping %q to apply the update: %w", spec.Name, err)
		}
		// Stop returns as soon as the daemon records itself stopped, which is
		// a moment before the process exits and the kernel drops its lock.
		// claim reads that lock, so without this wait an update that works
		// reports "already running" for losing a race with itself.
		if err := waitNotAlive(ctx, opts.Root, spec.Name, time.Minute); err != nil {
			return nil, err
		}
	}

	appendSessionLog(opts.Root, spec.Name, fmt.Sprintf(
		"[session %s] policy updated: %s → %s\n", spec.Name, prev.Spec.Digest(), spec.Digest()))

	return Start(ctx, StartOptions{
		Root:         opts.Root,
		Spec:         spec,
		SecretValues: opts.SecretValues,
		Progress:     opts.Progress,
		Timeout:      opts.Timeout,
		Update:       true,
	})
}

// CheckUpdatable refuses the edits that are not an update at all.
//
// Every surface must call this BEFORE rendering an approval summary, not only
// before applying one. A refusal discovered at apply time has already cost a
// human their attention on a screen describing something that cannot happen —
// and for the case below, describing it wrongly: `RenderUpdate` states that a
// persistent environment's disk is kept, which is exactly what dropping
// `Persist` would stop being true. `Update` checks it again, because the
// guarantee belongs to the operation and not to whoever asked for it.
func CheckUpdatable(prev *State, next Spec) error {
	// Turning persistence off would make `update` a second way to delete a
	// durable environment, and "destroy is the only thing that deletes one"
	// is the promise its approval screen makes. Refuse, and name the command
	// that is allowed to do it.
	if prev.Spec.Persist && !next.Persist {
		return fmt.Errorf("environment %q keeps its disk, and an update cannot take that away: dropping --persist would delete the disk on the next stop, which only `sandbox destroy %s` is allowed to do. Keep --persist, or destroy the environment and start a fresh session",
			next.Name, next.Name)
	}
	return nil
}

// waitNotAlive blocks until nothing holds the session's daemon lock.
func waitNotAlive(ctx context.Context, root, name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := LoadState(root, name)
		if err != nil || !st.Alive(root) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("session %q is still running %s after being asked to stop for an update", name, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// appendSessionLog records a launcher-side event in the session log, which
// for a persistent environment is a durable answer to "when did this box's
// policy change, and to what?". Failures are ignored: an audit line must
// never be the thing that stops an approved update.
func appendSessionLog(root, name, line string) {
	f, err := os.OpenFile(LogPath(root, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(line)
}
