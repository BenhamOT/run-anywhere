// Package sandbox defines the isolation-backend interface. Every platform
// (macOS VM, Linux rootless, Windows WSL2, future Wasm) implements Backend;
// the session layer never talks to a hypervisor directly. Keeping this seam
// narrow is what lets backends slot in without a rewrite.
package sandbox

import (
	"context"
	"fmt"
	"io"

	"runanywhere/internal/egress"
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
	// Pause suspends the sandbox without tearing it down: no guest code
	// runs until Resume, and everything in memory is kept. Callers must
	// not have a command in flight.
	//
	// A paused sandbox must not carry traffic. Whatever a backend uses to
	// reach the guest, a forwarded port is still reachable from outside
	// while the guest is frozen, and a backend that passes those bytes
	// through is writing into something that cannot answer.
	Pause(ctx context.Context) error
	// Resume restarts a paused sandbox. Resuming a running sandbox is a
	// no-op, so a caller that lost track of the state can always call it.
	//
	// It must return an instance that is actually usable again, rebuilding
	// whatever the pause cost it. A transport to the guest can die while
	// the guest cannot answer for itself, and no caller re-creates an
	// instance to recover: for the session layer a resume is the whole
	// repair, so a backend that returns a live VM it can no longer reach
	// has reported success for a box nothing can use.
	Resume(ctx context.Context) error
	// Close tears the sandbox down. Mounted data dirs live on the host
	// and survive; so does a StateDir, if the spec named one. Everything
	// else is discarded.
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
	// StateDir, when non-empty, is a host directory the caller owns where
	// the backend keeps this instance's durable state — its guest disk and
	// whatever identity it needs to be reached again. Create re-attaches an
	// instance already present there instead of building a fresh one, and
	// Close leaves the directory in place. Empty is the ephemeral default:
	// the backend picks its own scratch location and deletes it on Close.
	//
	// It is a location, not a grant: it says where the instance lives, never
	// what it may touch. Backends must not read any policy out of it.
	StateDir string
	Network  NetworkPolicy
}

// Mount maps a host directory into the sandbox.
type Mount struct {
	HostPath  string
	GuestPath string
}

// NetworkPolicy is deny-by-default egress control derived from the approved
// session spec; backends read it to build their in-guest egress rules.
//
// It is deliberately self-sufficient: between these fields and a Command's
// Phase, a backend has everything it needs to pick the right allowlist for
// any command it is handed, and no reason to invent a host of its own. That
// is what keeps "backends must not widen the spec" mechanically true rather
// than a convention.
type NetworkPolicy struct {
	// AllowHosts is the approved runtime allowlist, in canonical form
	// (see internal/egress). It may contain single-label wildcards.
	AllowHosts []string `json:"allow_hosts,omitempty"`
	// AllowRegistries reports that the human approved package-registry
	// egress for the whole session, so RegistryHosts apply to user
	// commands and not just to provisioning.
	AllowRegistries bool `json:"allow_registries,omitempty"`
	// RegistryHosts is the expansion of that grant — the package
	// registries the session's package manager fetches from. The session
	// layer computes it so the backend never has to guess which registry
	// a runtime uses.
	RegistryHosts []string `json:"registry_hosts,omitempty"`
	// ProvisionHosts are what RunAnywhere's own toolchain setup commands
	// reach. They apply during PhaseProvision only and are never available
	// to user code.
	ProvisionHosts []string `json:"provision_hosts,omitempty"`
}

// Phase distinguishes who authored the command being run, which is what
// decides the egress allowlist it runs under. It is not a grant: the sets a
// phase selects among all come from the approved NetworkPolicy.
type Phase int

const (
	// PhaseProvision is a RunAnywhere-authored setup or install step —
	// toolchain provisioning and boot-time package installs. It runs under
	// the provision and registry hosts in addition to the session's own
	// allowlist.
	PhaseProvision Phase = iota
	// PhaseRun is user (agent) code. It runs under the session allowlist,
	// plus the registry hosts only when the approved spec allows
	// registries. Reaching this phase locks the policy down for the rest
	// of the instance's life.
	PhaseRun
)

func (p Phase) String() string {
	if p == PhaseProvision {
		return "provision"
	}
	return "run"
}

// EgressFor is the allowlist a command in phase p runs under. Backends must
// build their rules from this rather than reading the fields directly: it is
// the single place the phase-to-hosts mapping lives, so a backend cannot
// disagree with the approval screen about what a session may reach.
//
// It returns an error rather than falling back to something permissive — a
// policy that will not parse is one nothing should be allowed to run under.
func (n NetworkPolicy) EgressFor(p Phase) (egress.Policy, error) {
	base, err := egress.NewPolicy(n.AllowHosts)
	if err != nil {
		return egress.Policy{}, fmt.Errorf("session allowlist: %w", err)
	}
	registries, err := egress.NewPolicy(n.RegistryHosts)
	if err != nil {
		return egress.Policy{}, fmt.Errorf("registry allowlist: %w", err)
	}
	if p == PhaseProvision {
		provision, err := egress.NewPolicy(n.ProvisionHosts)
		if err != nil {
			return egress.Policy{}, fmt.Errorf("provisioning allowlist: %w", err)
		}
		return base.Merge(provision).Merge(registries), nil
	}
	if n.AllowRegistries {
		return base.Merge(registries), nil
	}
	return base, nil
}

// Command is one command to run inside an instance.
type Command struct {
	// Shell is the command line, run via the guest shell from the app
	// working directory.
	Shell string
	// ExtraEnv overlays Spec.Env for this command only.
	ExtraEnv map[string]string
	// Phase selects which of NetworkPolicy's host sets this command runs
	// under. The session daemon sets PhaseProvision on toolchain and
	// package-install steps and PhaseRun on everything an agent asks for;
	// a command can never widen the approved policy, only pick the phase
	// the session layer assigned it.
	Phase  Phase
	Stdout io.Writer
	Stderr io.Writer
}
