//go:build !darwin

package vz

import (
	"context"
	"errors"

	"runanywhere/internal/sandbox"
)

func newPlatformBackend() sandbox.Backend { return &stubBackend{} }

type stubBackend struct{}

func (b *stubBackend) Name() string { return "macos-vz" }

func (b *stubBackend) Available(ctx context.Context) error {
	return errors.New("the macos-vz backend only runs on macOS")
}

func (b *stubBackend) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	return nil, b.Available(ctx)
}
