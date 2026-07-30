// Package sandboxtest provides an in-memory Backend for testing sandbox
// consumers (the session daemon) without any real isolation layer.
package sandboxtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"runanywhere/internal/sandbox"
)

// Backend records every call so tests can assert on the exact sequence of
// sandbox operations its consumer performs.
//
// The recorded slices are read by tests directly; mutations take mu because
// the session daemon deliberately runs some commands (a managed process's
// liveness probe, a log tail) alongside the one in its exec queue.
type Backend struct {
	// ExecResults maps a command's Shell string to the exit code the
	// fake should return. Unlisted commands exit 0.
	ExecResults map[string]int
	// ExecFunc, when set, decides a command's outcome instead of
	// ExecResults and may write to cmd.Stdout/cmd.Stderr. It is how a test
	// stands in for guest behaviour a fake has none of — a process that
	// stays up, and the probe that reports it.
	ExecFunc func(cmd sandbox.Command) (int, error)

	mu sync.Mutex
	// transportDown models a backend that has lost its channel to the guest
	// while the guest itself is fine — the shape of a real backend's
	// connection dying under a pause. Every Exec fails until a Resume
	// rebuilds it, which is the contract sandbox.Instance.Resume states and
	// the only way a session recovers.
	transportDown bool
	Created       []sandbox.Spec
	// Reattached[i] reports whether Created[i] found durable state already
	// in its StateDir — the fake's stand-in for "booted an existing disk
	// instead of cloning a fresh one".
	Reattached []bool
	Execs      []sandbox.Command
	closed     int
	paused     int
	resumed    int
}

// CloseCount, PauseCount and ResumeCount report the lifecycle calls the fake
// has seen. They are methods rather than fields because the daemon closes its
// instance from its own goroutine, after the client that asked for the stop
// has already been answered.
func (b *Backend) CloseCount() int  { return b.count(&b.closed) }
func (b *Backend) PauseCount() int  { return b.count(&b.paused) }
func (b *Backend) ResumeCount() int { return b.count(&b.resumed) }

// BreakTransport makes every subsequent Exec fail as if the backend's
// connection to the guest had died — what a pause that got written into
// costs a real backend. Resume clears it.
func (b *Backend) BreakTransport() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.transportDown = true
}

// TransportDown reports whether the fake's channel to the guest is broken.
func (b *Backend) TransportDown() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.transportDown
}

func (b *Backend) count(n *int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return *n
}

func (b *Backend) bump(n *int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	*n++
}

func New() *Backend { return &Backend{} }

func (b *Backend) Name() string                        { return "fake" }
func (b *Backend) Available(ctx context.Context) error { return nil }

// fakeDisk is the marker a persistent fake instance leaves in its StateDir,
// so consumers of this package can assert that durable state outlives Close
// the way a real backend's guest disk does.
const fakeDisk = "fake-disk"

func (b *Backend) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	reattached := false
	if spec.StateDir != "" {
		disk := filepath.Join(spec.StateDir, fakeDisk)
		if _, err := os.Stat(disk); err == nil {
			reattached = true
		} else {
			if err := os.MkdirAll(spec.StateDir, 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(disk, []byte("fake guest disk\n"), 0o600); err != nil {
				return nil, err
			}
		}
	}
	b.mu.Lock()
	b.Created = append(b.Created, spec)
	b.Reattached = append(b.Reattached, reattached)
	b.mu.Unlock()
	return &instance{backend: b, stateDir: spec.StateDir}, nil
}

type instance struct {
	backend  *Backend
	stateDir string
}

func (i *instance) Exec(ctx context.Context, cmd sandbox.Command) (int, error) {
	b := i.backend
	b.mu.Lock()
	b.Execs = append(b.Execs, cmd)
	fn, code, ok := b.ExecFunc, 0, false
	code, ok = b.ExecResults[cmd.Shell]
	down := b.transportDown
	b.mu.Unlock()
	if down {
		return -1, errors.New("connection to the guest is down")
	}
	if fn != nil {
		return fn(cmd)
	}
	if ok {
		return code, nil
	}
	return 0, nil
}

// ExecList copies the recorded commands, for assertions that may run while
// the daemon is still working.
func (b *Backend) ExecList() []sandbox.Command {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sandbox.Command(nil), b.Execs...)
}

func (i *instance) ForwardPort(ctx context.Context, guestPort int) (string, error) {
	return fmt.Sprintf("127.0.0.1:%d", guestPort), nil
}

func (i *instance) Pause(ctx context.Context) error {
	i.backend.bump(&i.backend.paused)
	return nil
}

// Resume counts the call and rebuilds the guest channel if it broke, which
// is what sandbox.Instance.Resume requires of a real backend: nothing above
// the seam re-creates an instance, so a resume that left the transport dead
// would report a ready session that no command can reach.
func (i *instance) Resume(ctx context.Context) error {
	b := i.backend
	b.mu.Lock()
	b.resumed++
	b.transportDown = false
	b.mu.Unlock()
	return nil
}

// Close counts the teardown and, for an ephemeral instance, discards the
// fake's state — a StateDir survives, exactly as a real backend's does.
func (i *instance) Close(ctx context.Context) error {
	i.backend.bump(&i.backend.closed)
	return nil
}
