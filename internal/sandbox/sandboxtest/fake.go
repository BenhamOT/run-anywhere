// Package sandboxtest provides an in-memory Backend for testing sandbox
// consumers (the session daemon) without any real isolation layer.
package sandboxtest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"runanywhere/internal/sandbox"
)

// Backend records every call so tests can assert on the exact sequence of
// sandbox operations its consumer performs.
type Backend struct {
	// ExecResults maps a command's Shell string to the exit code the
	// fake should return. Unlisted commands exit 0.
	ExecResults map[string]int

	Created []sandbox.Spec
	// Reattached[i] reports whether Created[i] found durable state already
	// in its StateDir — the fake's stand-in for "booted an existing disk
	// instead of cloning a fresh one".
	Reattached []bool
	Execs      []sandbox.Command
	Closed     int
	Paused     int
	Resumed    int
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
	b.Created = append(b.Created, spec)
	b.Reattached = append(b.Reattached, reattached)
	return &instance{backend: b, stateDir: spec.StateDir}, nil
}

type instance struct {
	backend  *Backend
	stateDir string
}

func (i *instance) Exec(ctx context.Context, cmd sandbox.Command) (int, error) {
	i.backend.Execs = append(i.backend.Execs, cmd)
	if code, ok := i.backend.ExecResults[cmd.Shell]; ok {
		return code, nil
	}
	return 0, nil
}

func (i *instance) ForwardPort(ctx context.Context, guestPort int) (string, error) {
	return fmt.Sprintf("127.0.0.1:%d", guestPort), nil
}

func (i *instance) Pause(ctx context.Context) error {
	i.backend.Paused++
	return nil
}

func (i *instance) Resume(ctx context.Context) error {
	i.backend.Resumed++
	return nil
}

// Close counts the teardown and, for an ephemeral instance, discards the
// fake's state — a StateDir survives, exactly as a real backend's does.
func (i *instance) Close(ctx context.Context) error {
	i.backend.Closed++
	return nil
}
