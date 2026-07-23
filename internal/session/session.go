// Package session implements persistent sandbox sessions: one VM held by a
// background daemon across CLI invocations, so an agent can boot once and
// exec repeatedly (build, test, read the failure, retry) without paying a
// VM boot per command.
//
// A session's isolation policy — repo dir, egress allowlist, registry
// access, forwarded ports, secret names — is declared once at start, shown
// on the approval screen, and fixed for the session's lifetime. An
// individual exec can never widen it.
//
// Anatomy: `start` spawns the same binary as a detached daemon process
// (hidden `sandbox-daemon` command) which boots the VM, then serves a
// JSON-over-unix-socket protocol from the session's state dir. Every other
// command (`exec`, `logs`, `list`, `stop`) is a thin client of that socket.
// State layout, wire protocol, and lifecycle live in this package so the
// CLI and the MCP server share one implementation.
package session

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"runanywhere/internal/sandbox"
	"runanywhere/internal/toolchain"
)

// DefaultIdle is how long a session survives without any client activity
// before the daemon shuts the VM down on its own.
const DefaultIdle = 30 * time.Minute

// Spec is a session's fixed, user-approved policy. The JSON tags are a
// public API (state files and `--json` output); rename with care.
type Spec struct {
	// Name identifies the session in every CLI command and names its
	// state dir.
	Name string `json:"name"`
	// RepoDir is the host directory mounted read-write at /app. Empty
	// means no host directory is shared: the daemon creates a private
	// scratch workspace under the session dir and mounts that at /app
	// instead. The workspace lives and dies with the session.
	RepoDir string `json:"repo_dir,omitempty"`
	// Runtime names the toolchain provisioned in the guest before any
	// command runs ("python3", "node", "python+uv"; empty = none — see
	// internal/toolchain). Picking a runtime grants no capability: its
	// setup commands are RunAnywhere-authored constants run once with
	// install-phase egress before the first user command, so Runtime is
	// excluded from the approval digest, like the name and timeouts.
	Runtime string `json:"runtime,omitempty"`
	// Packages are dependencies installed with the runtime's package
	// manager (pip, npm, gem) when the session starts, using
	// install-phase (registry) egress for just those commands. Unlike
	// the runtime, packages are agent-proposed code pulled into the
	// guest, so they appear on the approval screen and in the digest.
	Packages []string `json:"packages,omitempty"`
	// AllowHosts is the egress allowlist every exec runs under.
	AllowHosts []string `json:"allow_hosts,omitempty"`
	// AllowRegistries permits package-registry egress for every exec in
	// the session (the install-phase policy). With it set the runtime
	// lockdown is never applied, so grant it only to sessions that need
	// to install dependencies — and say so at approval time.
	AllowRegistries bool `json:"allow_registries"`
	// ForwardPorts are guest ports forwarded to localhost once the VM is
	// up, so a server started by an exec is reachable from the host.
	ForwardPorts []int `json:"forward_ports,omitempty"`
	// SecretNames are keychain/environment secrets injected as env vars
	// into the sandbox. Only the names are recorded; values reach the
	// daemon through its process environment and are never written to
	// disk or argv.
	SecretNames []string `json:"secret_names,omitempty"`
	// SetEnv is extra env applied to every exec, shell-expanded in the
	// guest (so $HOME works). Never put secret values here.
	SetEnv map[string]string `json:"set_env,omitempty"`
	// IdleSeconds is the idle shutdown timeout; 0 means DefaultIdle,
	// negative disables the timeout.
	IdleSeconds int `json:"idle_seconds,omitempty"`
	// MaxAgeSeconds caps the session's total lifetime regardless of
	// activity — the ceiling on "agents can spin up VMs freely". 0 or
	// negative means no cap (the idle timeout still applies).
	MaxAgeSeconds int `json:"max_age_seconds,omitempty"`
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// Validate checks the parts of a spec that would otherwise fail obscurely
// later (the name becomes a directory and a socket path).
func (s *Spec) Validate() error {
	if !validName.MatchString(s.Name) {
		return fmt.Errorf("session name %q must be lowercase letters, digits, and hyphens (max 41 chars)", s.Name)
	}
	rt, err := toolchain.Lookup(s.Runtime)
	if err != nil {
		return err
	}
	if err := rt.ValidatePackages(s.Packages); err != nil {
		return err
	}
	for _, p := range s.ForwardPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("forward port %d out of range", p)
		}
	}
	return nil
}

// Idle returns the effective idle timeout (0 = disabled).
func (s *Spec) Idle() time.Duration {
	switch {
	case s.IdleSeconds < 0:
		return 0
	case s.IdleSeconds == 0:
		return DefaultIdle
	default:
		return time.Duration(s.IdleSeconds) * time.Second
	}
}

// MaxAge returns the effective lifetime cap (0 = none).
func (s *Spec) MaxAge() time.Duration {
	if s.MaxAgeSeconds <= 0 {
		return 0
	}
	return time.Duration(s.MaxAgeSeconds) * time.Second
}

// ZeroGrant reports whether this spec asks for nothing a human could
// meaningfully approve: no egress, no registry access, no packages, no
// secrets, no host directory, and no forwarded ports — only a scratch
// workspace RunAnywhere creates and removes itself. Zero-grant sessions
// may start without the digest ceremony; anything above zero-grant
// keeps it in full. (Forwarded ports count as a grant: they let
// sandboxed code serve on the user's localhost. Packages count too:
// they pull agent-chosen code into the guest over the network.)
func (s *Spec) ZeroGrant() bool {
	return s.RepoDir == "" &&
		len(s.AllowHosts) == 0 &&
		!s.AllowRegistries &&
		len(s.Packages) == 0 &&
		len(s.SecretNames) == 0 &&
		len(s.ForwardPorts) == 0
}

// AppID is the keychain scope for the session's secrets: per-checkout
// when the session sits on a repo dir, so a secret stored once is
// available to every session on the same checkout; repo-less sessions
// get their own per-name scope.
func (s *Spec) AppID() string {
	if s.RepoDir != "" {
		return LocalAppID(s.RepoDir)
	}
	return "session-" + s.Name
}

// Digest fingerprints the approval-relevant parts of a spec, mirroring
// plan.Digest: `sandbox preflight` reports it, the human approves the
// rendered summary, and `sandbox start --approved=<digest>` refuses to
// boot if the policy changed since it was shown. The name and idle
// timeout are operational knobs, not policy, and are excluded — renaming
// a session must not require re-approval.
func (s *Spec) Digest() string {
	payload := struct {
		RepoDir         string            `json:"repo_dir"`
		AllowHosts      []string          `json:"allow_hosts"`
		AllowRegistries bool              `json:"allow_registries"`
		Packages        []string          `json:"packages"`
		ForwardPorts    []int             `json:"forward_ports"`
		SecretNames     []string          `json:"secret_names"`
		SetEnv          map[string]string `json:"set_env"`
	}{s.RepoDir, s.AllowHosts, s.AllowRegistries, s.Packages, s.ForwardPorts, s.SecretNames, s.SetEnv}
	b, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("session digest: %v", err)) // plain data; cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// Render is the human-readable approval summary for a session — the
// session-model counterpart of preflight.Render, and the single source of
// what a human sees before granting a session its policy.
func (s *Spec) Render() string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("Sandbox session %q wants:", s.Name)
	w("")
	if s.RepoDir != "" {
		w("  Repo      %s — mounted read-write at /app in the VM", s.RepoDir)
	} else {
		w("  Workspace a scratch folder RunAnywhere creates for this session —")
		w("            no host directory is shared; it is removed with the session")
	}
	rt, _ := toolchain.Lookup(s.Runtime) // validated with the spec
	if rt.Name != "" && rt.Name != "none" {
		w("  Runtime   %s — provisioned by RunAnywhere before any command runs", rt.Name)
	}
	if len(s.Packages) > 0 {
		w("  Packages  %s", strings.Join(s.Packages, ", "))
		w("            installed with %s from package registries when the session starts", rt.PackageManager)
	}

	switch {
	case s.AllowRegistries && len(s.AllowHosts) > 0:
		w("  Network   %s, plus package registries (installs allowed", strings.Join(s.AllowHosts, ", "))
		w("            for the whole session)")
	case s.AllowRegistries:
		w("  Network   package registries only (installs allowed for the")
		w("            whole session)")
	case len(s.AllowHosts) > 0:
		w("  Network   %s — everything else denied", strings.Join(s.AllowHosts, ", "))
	default:
		w("  Network   none — all egress denied")
	}

	if len(s.SecretNames) > 0 {
		w("  Secrets   %s — injected as env vars, values never on disk", strings.Join(s.SecretNames, ", "))
	}
	if len(s.ForwardPorts) > 0 {
		ports := make([]string, len(s.ForwardPorts))
		for i, p := range s.ForwardPorts {
			ports[i] = fmt.Sprint(p)
		}
		w("  Ports     guest %s forwarded to localhost", strings.Join(ports, ", "))
	}
	if len(s.SetEnv) > 0 {
		keys := make([]string, 0, len(s.SetEnv))
		for k := range s.SetEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			label := "  Env       "
			if i > 0 {
				label = "            "
			}
			w("%s%s=%s", label, k, s.SetEnv[k])
		}
	}
	if idle := s.Idle(); idle > 0 {
		w("  Idle      stops by itself after %s without a command", idle)
	} else {
		w("  Idle      no timeout — runs until `sandbox stop %s`", s.Name)
	}
	if maxAge := s.MaxAge(); maxAge > 0 {
		w("  Lifetime  hard stop after %s, active or not", maxAge)
	}

	w("")
	w("Every command later run in this session is confined to this policy;")
	w("no individual command can widen it.")
	return b.String()
}

// sandboxSpec maps the session policy onto the backend seam. secretValues
// are the resolved values for SecretNames — in memory only. appDir is the
// host directory to mount at /app: the repo dir, or the session's scratch
// workspace when the spec has none. The runtime's env rides ExpandEnv
// alongside SetEnv (SetEnv wins on a key collision, so a session can
// still override e.g. a venv location).
func (s *Spec) sandboxSpec(secretValues map[string]string, appDir string) sandbox.Spec {
	var expand map[string]string
	rt, _ := toolchain.Lookup(s.Runtime) // validated at start
	if len(rt.Env) > 0 || len(s.SetEnv) > 0 {
		expand = make(map[string]string, len(rt.Env)+len(s.SetEnv))
		for k, v := range rt.Env {
			expand[k] = v
		}
		for k, v := range s.SetEnv {
			expand[k] = v
		}
	}
	return sandbox.Spec{
		AppName:   "session-" + s.Name,
		RepoDir:   appDir,
		Env:       secretValues,
		ExpandEnv: expand,
		Network:   sandbox.NetworkPolicy{AllowHosts: s.AllowHosts},
	}
}

// GuestAppDir is where the workspace (repo checkout or scratch dir)
// appears inside the session VM. The vz backend mounts to the same path
// (its guestAppDir constant); keep them in sync.
const GuestAppDir = "/app"
