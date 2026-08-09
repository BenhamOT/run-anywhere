package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// Session status values as stored in state.json.
const (
	StatusStarting = "starting" // daemon spawned, VM booting
	StatusReady    = "ready"    // socket serving, execs accepted
	StatusPaused   = "paused"   // daemon alive, guest vCPUs suspended
	StatusFailed   = "failed"   // daemon exited before becoming ready
	// StatusStopped is a persistent environment that was shut down
	// cleanly: no daemon, no VM, but its disk is still here and
	// `sandbox resume` re-attaches to it. Only Persist sessions reach
	// this state — an ephemeral one removes its whole dir instead.
	StatusStopped = "stopped"
)

// State is what the daemon records about a session. It contains no secret
// values, ever — it lives on disk.
type State struct {
	Spec Spec `json:"spec"`
	PID  int  `json:"pid,omitempty"`
	// Created is when the session (or environment) was first started;
	// Booted is when its current VM came up. They differ for a persistent
	// environment that has been resumed, which is why uptime reads Booted.
	Created time.Time `json:"created"`
	Booted  time.Time `json:"booted,omitempty"`
	Status  string    `json:"status"`
	Error   string    `json:"error,omitempty"`
	// Forwards maps guest port ("8000") to the host address serving it.
	Forwards map[string]string `json:"forwards,omitempty"`
	Backend  string            `json:"backend,omitempty"`
	// Workspace is the host path of the dir mounted at /app when the spec
	// has no repo dir. Removed with the session — which for a persistent
	// environment means "when it is destroyed", not "when it stops".
	Workspace string `json:"workspace,omitempty"`
	// Digest is the approved policy digest of a persistent environment,
	// recorded when it was created. Its guest disk is bound to it: a start
	// whose spec digests differently is refused rather than allowed to
	// re-attach, so durable state written under one approved policy is
	// never handed to a session approved under another.
	Digest string `json:"digest,omitempty"`
	// Provisioned records what the guest disk already has installed, so a
	// resume skips the runtime setup and boot-time package installs
	// instead of re-running them (and re-entering provision-phase egress)
	// on every boot. Nil for ephemeral sessions, whose disk never lasts
	// long enough for the question to arise.
	Provisioned *Provisioned `json:"provisioned,omitempty"`
	// Updated is when this box's policy was last re-approved and changed by
	// `sandbox update`. Zero for a box still running the policy it was
	// started with. The session log carries the digests it moved between; this
	// is the part `sandbox list` can show without reading it.
	Updated time.Time `json:"updated,omitempty"`
	// Stopped is when a persistent environment was last parked.
	Stopped time.Time `json:"stopped,omitempty"`
	// StopReason says why it was parked (see the Stop* constants). An
	// environment whose job is to keep something running has to be able to
	// answer "why is my thing off?" without a log grep — the idle timeout,
	// the lifetime cap and an explicit stop look identical otherwise.
	StopReason string `json:"stop_reason,omitempty"`
	// Processes are the managed processes this session was told to run —
	// the long-running work an exec has no home for. They outlive the
	// daemon, which is what lets a resumed environment bring its work back
	// with it (for the ones marked Autostart). Liveness is never read from
	// here: it is always a probe against the running guest.
	Processes []ManagedProcess `json:"processes,omitempty"`
}

// Why a session is not running, as recorded in state.json.
const (
	StopRequested  = "requested" // `sandbox stop`, or the stop op
	StopIdle       = "idle"      // no client contact and nothing running
	StopMaxAge     = "max-age"   // the hard lifetime cap
	StopTerminated = "terminated"
	// StopForUpdate is the stop half of `sandbox update`: the box is coming
	// straight back under a newly approved policy. It is recorded like any
	// other reason so a box parked by an update that then failed to boot says
	// why it is off, rather than looking like an ordinary stop.
	StopForUpdate = "update"
)

// Provisioned is the toolchain state baked into a persistent environment's
// disk by an earlier boot.
type Provisioned struct {
	Runtime  string   `json:"runtime"`
	Packages []string `json:"packages,omitempty"`
}

// Matches reports whether an already-provisioned disk satisfies what a
// boot asks for. runtime is the resolved toolchain name, not the spec's
// spelling of it. Anything else — a different runtime, an added package —
// means provisioning runs again.
func (p *Provisioned) Matches(runtime string, packages []string) bool {
	if p == nil || p.Runtime != runtime || len(p.Packages) != len(packages) {
		return false
	}
	for i := range p.Packages {
		if p.Packages[i] != packages[i] {
			return false
		}
	}
	return true
}

// DefaultRoot is where session state dirs live: alongside the rest of
// RunAnywhere's cache state. RUNANYWHERE_SESSION_ROOT overrides it (tests,
// CI, agents wanting isolation). Keep the path short — each session's
// unix socket lives under it, and socket paths cap at ~104 bytes.
func DefaultRoot() (string, error) {
	if v := os.Getenv("RUNANYWHERE_SESSION_ROOT"); v != "" {
		return v, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cache, "runanywhere", "sessions"), nil
}

// Dir is a session's state dir; SocketPath and LogPath name the files the
// daemon and its clients rendezvous on inside it.
func Dir(root, name string) string        { return filepath.Join(root, name) }
func SocketPath(root, name string) string { return filepath.Join(Dir(root, name), "daemon.sock") }
func LogPath(root, name string) string    { return filepath.Join(Dir(root, name), "session.log") }
func statePath(root, name string) string  { return filepath.Join(Dir(root, name), "state.json") }

// WorkspaceDir is the dir a repo-less session mounts at /app; it lives
// inside the session dir so a clean stop removes it with the rest (a
// persistent environment keeps its session dir, so its workspace survives
// until the environment is destroyed).
func WorkspaceDir(root, name string) string { return filepath.Join(Dir(root, name), "workspace") }

// VMDir is where a persistent environment's backend state lives — the
// guest disk and the key that reaches it. It sits inside the session dir
// so Remove reclaims the environment in one call, and it is handed to the
// backend as sandbox.Spec.StateDir. Ephemeral sessions never get one.
func VMDir(root, name string) string { return filepath.Join(Dir(root, name), "vm") }

// LoadState reads a session's state file. os.IsNotExist errors mean no
// such session.
func LoadState(root, name string) (*State, error) {
	b, err := os.ReadFile(statePath(root, name))
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("session %s: corrupt state file: %w", name, err)
	}
	return &st, nil
}

// SaveState writes the state file atomically so clients polling it never
// see a partial write.
func SaveState(root string, st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	p := statePath(root, st.Spec.Name)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Alive reports whether the daemon that owns this session is still
// running. The authority is the daemon's lock, not its pid — see
// liveness.go for why a pid alone gives the wrong answer after a restart.
// The pid probe is only a fallback for when the lock cannot be consulted.
func (st *State) Alive(root string) bool {
	if held, known := lockHeld(root, st.Spec.Name); known {
		return held
	}
	if st.PID <= 0 {
		return false
	}
	// Signal 0 probes for existence without touching the process.
	return syscall.Kill(st.PID, 0) == nil
}

// Info is one row of `sandbox list`.
type Info struct {
	State State `json:"state"`
	// Live is "running", "starting", "paused", "stopped" (a persistent
	// environment parked with its disk intact) or "dead" (a stale claim
	// left by a crashed daemon, which `sandbox stop` cleans up).
	Live   string `json:"live"`
	Uptime string `json:"uptime,omitempty"`
}

// List enumerates every session state dir under root, including stale ones
// left by a crashed daemon (reported as dead so `stop` can clean them up).
func List(root string) ([]Info, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var infos []Info
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		infos = append(infos, infoFor(root, e.Name()))
	}
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].State.Spec.Name < infos[j].State.Spec.Name
	})
	return infos, nil
}

// InfoFor is List's answer for a single name — the recorded state plus a
// liveness verdict derived from the daemon's lock, never from a socket and
// never from a remembered pid, so it is a genuinely live answer with zero
// daemon contact. It returns an error satisfying os.IsNotExist when nothing
// claims the name.
func InfoFor(root, name string) (Info, error) {
	if _, err := os.Stat(Dir(root, name)); err != nil {
		return Info{}, err
	}
	return infoFor(root, name), nil
}

// infoFor builds one Info row for a session dir that exists.
func infoFor(root, name string) Info {
	st, err := LoadState(root, name)
	if err != nil {
		// A dir without readable state is still a claim on the name;
		// surface it as dead rather than hiding it.
		return Info{State: State{Spec: Spec{Name: name}}, Live: "dead"}
	}
	info := Info{State: *st, Live: "dead"}
	switch {
	case st.Alive(root):
		switch st.Status {
		case StatusReady:
			info.Live = "running"
		case StatusStarting:
			info.Live = "starting"
		case StatusPaused:
			info.Live = "paused"
		}
	case st.Status == StatusStopped:
		// Parked, not wreckage: the daemon is gone on purpose and the
		// environment's disk is waiting for `sandbox resume`.
		info.Live = "stopped"
	}
	switch info.Live {
	case "running", "starting", "paused":
		since := st.Booted
		if since.IsZero() {
			since = st.Created
		}
		info.Uptime = time.Since(since).Round(time.Second).String()
	}
	return info
}

// Remove deletes a session's state dir — for a persistent environment,
// that is the environment itself. Callers must ensure the daemon is not
// alive first; Destroy is the safe entry point.
func Remove(root, name string) error {
	return os.RemoveAll(Dir(root, name))
}

// DiskBytes reports how much space an environment's durable state is
// actually taking on the host. It sums allocated blocks rather than
// apparent size, because the guest disk begins as a copy-on-write clone of
// the shared base image and only occupies what the guest has written.
func DiskBytes(root, name string) int64 {
	var total int64
	filepath.WalkDir(VMDir(root, name), func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries just don't count
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if sys, ok := info.Sys().(*syscall.Stat_t); ok {
			total += int64(sys.Blocks) * 512
		}
		return nil
	})
	return total
}
