package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"runanywhere/internal/approval/queue"
	"runanywhere/internal/secrets"
)

// ErrNeedsApproval marks a start of a granting policy that carried no
// approval. Surfaces wrap it with their own instructions — the CLI names
// the preflight command, the MCP server names the preflight tool — but the
// gate itself lives in Start, once.
var ErrNeedsApproval = errors.New("needs human approval")

// StartOptions configures Start.
type StartOptions struct {
	Root string
	Spec Spec
	// SecretValues are the resolved values for Spec.SecretNames. They
	// reach the daemon through its process environment only.
	SecretValues map[string]string
	// Progress receives boot log lines while waiting for readiness.
	Progress io.Writer
	// Timeout bounds the wait for the VM to become ready. The first boot
	// on a machine downloads the guest base image, so the default is
	// generous (15 minutes).
	Timeout time.Duration
	// Update marks this start as the second half of `sandbox update`: the
	// box already exists, its policy has just been re-approved, and it is
	// being brought back under the new one. It changes what claim does with
	// the state that is already there — carry it over and re-bind it, rather
	// than treat it as a stale claim to reap or a disk to refuse. Only
	// session.Update sets it, and only after the transition digest checked
	// out — an update carries its own approval, so the digest gate below
	// does not run again here.
	Update bool
	// Approved is the digest of the human's yes: from `preflight`'s output
	// over the agent path, or the spec's own digest when a human just
	// approved interactively at a TTY. Start refuses a granting policy
	// whose Approved is absent or stale — the digest gate lives HERE, once,
	// not per-surface.
	Approved string
	// Resumed marks a boot of an environment under the policy it already
	// recorded. Nothing can widen on a resume, so the approval gate does
	// not run; claim still refuses a disk whose digest differs.
	Resumed bool
}

// Start claims the session name, spawns the detached daemon process that
// owns the VM, and waits until the session is ready (or the daemon dies,
// in which case the log tail comes back in the error).
//
// Order matters and is fixed: Validate → digest gate → (opt-in) consume a
// GUI approval record → claim → spawn. The record is spent before the
// daemon spawns so a boot-crash loop cannot replay one yes.
func Start(ctx context.Context, opts StartOptions) (*State, error) {
	spec := opts.Spec
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if opts.Progress == nil {
		opts.Progress = io.Discard
	}
	if opts.Timeout == 0 {
		opts.Timeout = 15 * time.Minute
	}

	digest := spec.Digest()
	if opts.Approved != "" && opts.Approved != digest {
		return nil, fmt.Errorf("approved digest does not match this session policy (approved %s, policy is %s) — the policy changed since it was shown; re-run preflight and re-approve", opts.Approved, digest)
	}
	// ZeroGrant is the exemption predicate, exactly as it always was for
	// the digest ceremony — which is what keeps execute_code a single tool
	// call. Resume re-boots an already-approved policy; an update carries
	// its own transition approval.
	if !spec.ZeroGrant() && !opts.Resumed && !opts.Update {
		if opts.Approved == "" {
			return nil, fmt.Errorf("session %q grants capabilities — network, registries, packages, secrets, a host directory, ports, or persistence — and %w", spec.Name, ErrNeedsApproval)
		}
		// Opt-in enforcement: with approval.require_gui set in this user's
		// config.json, a yes must exist as a queue record raised through
		// the GUI — a window the agent does not compose — and is spent by
		// this exact policy: digest AND summary, byte-compared.
		if queue.RequireGUI() {
			store, err := queue.Open("")
			if err != nil {
				return nil, err
			}
			if err := store.Consume(digest, spec.Render()); err != nil {
				return nil, fmt.Errorf("this machine requires GUI approval for sessions above zero-grant: %w", err)
			}
		}
	}

	if _, err := claim(opts.Root, spec, opts.Update); err != nil {
		return nil, err
	}
	// Only wreckage gets cleaned up on a failure path: a persistent
	// environment's dir holds its disk, and losing that to a boot timeout
	// would be the one unrecoverable mistake here. An update's dir is not
	// wreckage either, whatever kind of session it is — it holds the /app
	// workspace and the process records of a box that already existed, and an
	// interrupted policy edit must not be the thing that deletes them. It is
	// left recorded as failed, which `update` can retry and `stop` can clear.
	discard := func() {
		if !spec.Persist && !opts.Update {
			Remove(opts.Root, spec.Name)
		}
	}

	logFile, err := os.OpenFile(LogPath(opts.Root, spec.Name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "sandbox-daemon", "--root", opts.Root, spec.Name)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	// New session: the daemon survives this process exiting.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// Secret values ride the child's environment — never argv, never disk.
	cmd.Env = os.Environ()
	for k, v := range opts.SecretValues {
		cmd.Env = append(cmd.Env, SecretEnvPrefix+k+"="+v)
	}
	if err := cmd.Start(); err != nil {
		discard()
		return nil, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// Wait for readiness, streaming the boot log so multi-minute image
	// downloads and VM boots don't look hung.
	var logOffset int64
	tailLog := func() {
		f, err := os.Open(LogPath(opts.Root, spec.Name))
		if err != nil {
			return
		}
		defer f.Close()
		f.Seek(logOffset, io.SeekStart)
		n, _ := io.Copy(opts.Progress, f)
		logOffset += n
	}
	deadline := time.Now().Add(opts.Timeout)
	for {
		tailLog()
		st, err := LoadState(opts.Root, spec.Name)
		if err == nil {
			switch st.Status {
			case StatusReady:
				if _, err := Ping(opts.Root, spec.Name); err == nil {
					return st, nil
				}
			case StatusFailed:
				return nil, fmt.Errorf("session %q failed to start: %s\n%s", spec.Name, st.Error, logTail(opts.Root, spec.Name))
			}
		}
		select {
		case err := <-exited:
			tailLog()
			// Prefer the recorded failure reason over a bare exit code.
			if st, stErr := LoadState(opts.Root, spec.Name); stErr == nil && st.Status == StatusFailed {
				return nil, fmt.Errorf("session %q failed to start: %s\n%s", spec.Name, st.Error, logTail(opts.Root, spec.Name))
			}
			return nil, fmt.Errorf("session daemon exited before becoming ready (%v)\n%s", err, logTail(opts.Root, spec.Name))
		case <-ctx.Done():
			cmd.Process.Kill()
			discard()
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			return nil, fmt.Errorf("session %q did not become ready within %s\n%s", spec.Name, opts.Timeout, logTail(opts.Root, spec.Name))
		}
	}
}

// claim takes the session name for spec and writes the starting state the
// daemon will pick up. An alive daemon owns its name; a dead one left a
// stale dir we can reap. A persistent environment is neither — its dir IS
// the environment, so a start re-attaches to it instead, and only if the
// policy still digests the same.
//
// updating inverts that last rule on purpose, and is the only thing that
// may: `sandbox update` exists to move an existing box onto a newly approved
// policy, so it re-binds the disk instead of refusing it. See update.go for
// why that is safe only alongside an approval screen that says what is being
// carried forward.
func claim(root string, spec Spec, updating bool) (*State, error) {
	carry := false
	prev, loadErr := LoadState(root, spec.Name)
	switch {
	case loadErr == nil && prev.Alive(root):
		return nil, fmt.Errorf("session %q is already running (pid %d) — pick another name or `sandbox stop %s` first", spec.Name, prev.PID, spec.Name)
	case updating:
		if loadErr != nil {
			return nil, fmt.Errorf("session %q has no readable state to update", spec.Name)
		}
		// The approved transition. Everything durable about the box is kept
		// (below) and its disk is re-bound to the policy just approved —
		// which is exactly the move the persistent case below refuses when
		// nobody approved it.
		carry = true
	case loadErr == nil && prev.Spec.Persist:
		// The disk is bound to the policy that created it. Re-attaching it
		// under a different one would hand state written under an approved
		// grant to a session the human never approved for it — so the
		// answer is a refusal an agent can act on, not a re-approval prompt
		// asking a human to reason about where the state came from.
		if prev.Digest == "" || prev.Digest != spec.Digest() {
			return nil, fmt.Errorf("environment %q already exists and its disk is bound to a different policy (approved %s, this start is %s) — resume it with `sandbox resume %s`, re-approve the change with `sandbox update %s`, start this policy under another name, or discard the environment with `sandbox destroy %s`",
				spec.Name, shortDigest(prev.Digest), shortDigest(spec.Digest()), spec.Name, spec.Name, spec.Name)
		}
		carry = true
	case loadErr == nil:
		if err := Remove(root, spec.Name); err != nil {
			return nil, err
		}
	default:
		if _, statErr := os.Stat(Dir(root, spec.Name)); statErr == nil {
			// Dir exists but state is unreadable: also stale.
			if err := Remove(root, spec.Name); err != nil {
				return nil, err
			}
		}
	}
	if err := os.MkdirAll(Dir(root, spec.Name), 0o755); err != nil {
		return nil, err
	}
	now := time.Now()
	st := &State{Spec: spec, Created: now, Booted: now, Status: StatusStarting}
	switch {
	case carry:
		// Carry over what the environment already is. Only the spec is
		// refreshed, because the knobs the digest deliberately excludes —
		// idle, max-age — may legitimately differ between runs.
		st.Created = prev.Created
		st.Digest = prev.Digest
		st.Provisioned = prev.Provisioned
		st.Workspace = prev.Workspace
		// The processes are as much a part of the environment as its disk:
		// dropping them here is how a resumed box comes back with nothing
		// running in it and no record that anything ever was.
		st.Processes = prev.Processes
		if updating {
			st.Updated = now
			// The re-bind. State.Digest is what every later boot is checked
			// against, so writing the new policy's digest here is what makes
			// the approved policy — and only it — able to re-attach this disk
			// from now on. A spec that dropped Persist never reaches this
			// (checkUpdatable refuses it), so a durable disk cannot lose its
			// binding by being updated into an ephemeral session.
			if spec.Persist {
				st.Digest = spec.Digest()
			}
			// A box that keeps no disk is rebuilt by this boot, so what an
			// earlier one installed is not there to be skipped.
			if !spec.Persist {
				st.Provisioned = nil
			}
		}
	case spec.Persist:
		st.Digest = spec.Digest()
	}
	if err := SaveState(root, st); err != nil {
		return nil, err
	}
	return st, nil
}

// ResumeOptions configures Resume. There is deliberately no Spec field:
// the policy comes from what the environment already recorded, so a resume
// cannot widen what a human approved.
type ResumeOptions struct {
	Root string
	Name string
	// Store resolves the environment's secrets again — values were never
	// written to disk, so every boot looks them up afresh.
	Store    secrets.Store
	Progress io.Writer
	Timeout  time.Duration
}

// Resume makes a parked environment usable again, whichever way it is
// parked: a paused session has its guest restarted, a stopped one boots
// and re-attaches to its disk, and a running one is already fine. Callers
// that lost track of the state can always just call this.
func Resume(ctx context.Context, opts ResumeOptions) (*State, error) {
	st, err := LoadState(opts.Root, opts.Name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no session named %q", opts.Name)
	}
	if err != nil {
		return nil, err
	}
	if st.Alive(opts.Root) {
		return unpause(opts.Root, opts.Name)
	}
	if !st.Spec.Persist {
		return nil, fmt.Errorf("session %q is not a persistent environment, so it left no disk to resume — start a new session (add --persist to keep the next one)", opts.Name)
	}
	secretValues, err := ResolveSecrets(opts.Store, st.Spec.AppID(), st.Spec.EffectiveSecretNames())
	if err != nil {
		return nil, err
	}
	return Start(ctx, StartOptions{
		Root:         opts.Root,
		Spec:         st.Spec,
		SecretValues: secretValues,
		Progress:     opts.Progress,
		Timeout:      opts.Timeout,
		// The recorded policy was approved when the environment was
		// created (or last updated); a resume re-boots it and can widen
		// nothing, so the approval gate does not run again.
		Resumed: true,
	})
}

// Destroy removes an environment and everything durable about it: its
// guest disk, its workspace, and its claim on the name. A running session
// is stopped first — there is no way to delete a disk out from under a
// live VM.
func Destroy(ctx context.Context, root, name string) error {
	st, err := LoadState(root, name)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(Dir(root, name)); statErr != nil {
			return fmt.Errorf("no session named %q", name)
		}
	} else if err == nil && st.Alive(root) {
		if err := Stop(ctx, root, name); err != nil {
			return err
		}
	}
	return Remove(root, name)
}

// shortDigest trims a digest for an error message, where the point is
// "these differ", not the hash itself.
func shortDigest(d string) string {
	if d == "" {
		return "(none recorded)"
	}
	if len(d) > 19 {
		return d[:19] + "…"
	}
	return d
}

func logTail(root, name string) string {
	out, err := Logs(root, name, 15)
	if err != nil || out == "" {
		return "(no session log captured)"
	}
	return "--- session log (tail) ---\n" + out
}
