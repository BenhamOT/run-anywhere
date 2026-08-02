//go:build !linux

package linuxns

import (
	"context"
	"fmt"
	"runtime"

	"runanywhere/internal/sandbox"
)

func newPlatformBackend() sandbox.Backend { return &unsupported{} }

// unsupported keeps the package compiling everywhere, so the rest of the
// tree can name this backend without build tags. Everything it does is
// explain itself.
type unsupported struct{}

func (u *unsupported) Name() string { return "linux-rootless" }

func (u *unsupported) Available(ctx context.Context) error {
	return fmt.Errorf("the rootless Linux sandbox needs Linux namespaces and this is %s", runtime.GOOS)
}

func (u *unsupported) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	return nil, u.Available(ctx)
}

// RunInit exists so cmd/runanywhere can dispatch the re-exec argument
// without build tags. Nothing on another platform can reach it — the
// re-exec only ever happens from Create.
func RunInit() error {
	return fmt.Errorf("%s is only used inside a Linux sandbox, and this is %s", InitArg, runtime.GOOS)
}
