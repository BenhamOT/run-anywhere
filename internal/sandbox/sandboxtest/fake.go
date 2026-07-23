// Package sandboxtest provides an in-memory Backend for testing sandbox
// consumers (the session daemon) without any real isolation layer.
package sandboxtest

import (
	"context"
	"fmt"

	"runanywhere/internal/sandbox"
)

// Backend records every call so tests can assert on the exact sequence of
// sandbox operations its consumer performs.
type Backend struct {
	// ExecResults maps a command's Shell string to the exit code the
	// fake should return. Unlisted commands exit 0.
	ExecResults map[string]int

	Created []sandbox.Spec
	Execs   []sandbox.Command
	Closed  int
}

func New() *Backend { return &Backend{} }

func (b *Backend) Name() string                        { return "fake" }
func (b *Backend) Available(ctx context.Context) error { return nil }

func (b *Backend) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	b.Created = append(b.Created, spec)
	return &instance{backend: b}, nil
}

type instance struct {
	backend *Backend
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

func (i *instance) Close(ctx context.Context) error {
	i.backend.Closed++
	return nil
}
