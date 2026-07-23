// Package sandbox defines the isolation-backend interface. Every platform
// (macOS VM, Linux rootless, Windows WSL2, future Wasm) implements Backend;
// the session layer never talks to a hypervisor directly. Keeping this seam
// narrow is what lets backends slot in without a rewrite.
package sandbox

import (
	"context"
	"io"
)

// Backend creates isolated environments on a particular platform.
type Backend interface {
	// Name identifies the backend, e.g. "macos-vz", "linux-rootless".
	Name() string
	// Available reports whether the backend can run on this host,
	// returning a descriptive error when it can't (missing kernel
	// feature, unsupported OS version, not yet implemented).
	Available(ctx context.Context) error
	// Create builds an isolated instance from spec. The instance owns
	// all resources it allocates and releases them on Close.
	Create(ctx context.Context, spec Spec) (Instance, error)
}

// Instance is one running sandbox holding one app.
type Instance interface {
	// Exec runs a shell command inside the sandbox at the app workdir
	// and returns its exit code. Output streams to the writers in cmd.
	Exec(ctx context.Context, cmd Command) (int, error)
	// ForwardPort exposes guestPort on the host and returns the host
	// address (e.g. "127.0.0.1:8000").
	ForwardPort(ctx context.Context, guestPort int) (string, error)
	// Close tears the sandbox down. Mounted data dirs live on the host
	// and survive; everything else is discarded.
	Close(ctx context.Context) error
}

// Spec describes the environment an app needs. It is derived entirely from
// the human-approved session spec — backends must not widen it.
type Spec struct {
	// AppName is a human-readable label, used for VM/instance naming.
	AppName string
	// RepoDir is the host path of the fetched repo, mounted as the
	// working directory inside the sandbox.
	RepoDir string
	// DataMounts are host directories mapped read-write into the guest.
	// These are the only writable host paths besides RepoDir.
	DataMounts []Mount
	// Env is injected at exec time (includes secret values); it must
	// never be written to disk by the backend. Values are passed
	// literally — no shell expansion.
	Env map[string]string
	// ExpandEnv is injected like Env but values are shell-expanded in
	// the guest (e.g. "$HOME/.cache"). Never put secrets here.
	ExpandEnv map[string]string
	Network   NetworkPolicy
}

// Mount maps a host directory into the sandbox.
type Mount struct {
	HostPath  string
	GuestPath string
}

// NetworkPolicy is deny-by-default egress control. The JSON tags are a
// public API (emitted by `runanywhere plan --json`); rename with care.
type NetworkPolicy struct {
	// AllowRegistries permits well-known package registries; set only
	// during install steps.
	AllowRegistries bool `json:"allow_registries"`
	// AllowHosts is the approved runtime allowlist of hostnames.
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

// Command is one command to run inside an instance.
type Command struct {
	// Shell is the command line, run via the guest shell from the app
	// working directory.
	Shell string
	// ExtraEnv overlays Spec.Env for this command only.
	ExtraEnv map[string]string
	// AllowRegistries widens egress to well-known package registries for
	// this command only; the session daemon sets it on toolchain and
	// package-install steps, and on user commands only when the approved
	// spec allows registries.
	AllowRegistries bool
	Stdout          io.Writer
	Stderr          io.Writer
}
