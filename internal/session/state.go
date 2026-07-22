package session

import (
	"encoding/json"
	"errors"
	"fmt"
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
	StatusFailed   = "failed"   // daemon exited before becoming ready
)

// State is what the daemon records about a live session. It contains no
// secret values, ever — it lives on disk.
type State struct {
	Spec    Spec      `json:"spec"`
	PID     int       `json:"pid,omitempty"`
	Created time.Time `json:"created"`
	Status  string    `json:"status"`
	Error   string    `json:"error,omitempty"`
	// Forwards maps guest port ("8000") to the host address serving it.
	Forwards map[string]string `json:"forwards,omitempty"`
	Backend  string            `json:"backend,omitempty"`
	// Workspace is the host path of the scratch dir mounted at /app when
	// the spec has no repo dir. Removed with the session.
	Workspace string `json:"workspace,omitempty"`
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

// WorkspaceDir is the scratch dir a repo-less session mounts at /app; it
// lives inside the session dir so a clean stop removes it with the rest.
func WorkspaceDir(root, name string) string { return filepath.Join(Dir(root, name), "workspace") }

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

// Alive reports whether the daemon process recorded in st still exists.
func (st *State) Alive() bool {
	if st.PID <= 0 {
		return false
	}
	// Signal 0 probes for existence without touching the process.
	return syscall.Kill(st.PID, 0) == nil
}

// Info is one row of `sandbox list`.
type Info struct {
	State  State  `json:"state"`
	Live   string `json:"live"` // "running", "starting", or "dead"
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
		st, err := LoadState(root, e.Name())
		if err != nil {
			// A dir without readable state is still a claim on the
			// name; surface it as dead rather than hiding it.
			infos = append(infos, Info{State: State{Spec: Spec{Name: e.Name()}}, Live: "dead"})
			continue
		}
		info := Info{State: *st, Live: "dead"}
		if st.Alive() {
			switch st.Status {
			case StatusReady:
				info.Live = "running"
			case StatusStarting:
				info.Live = "starting"
			}
		}
		if info.Live == "running" || info.Live == "starting" {
			info.Uptime = time.Since(st.Created).Round(time.Second).String()
		}
		infos = append(infos, info)
	}
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].State.Spec.Name < infos[j].State.Spec.Name
	})
	return infos, nil
}

// Remove deletes a session's state dir. Callers must ensure the daemon is
// not alive first.
func Remove(root, name string) error {
	return os.RemoveAll(Dir(root, name))
}
