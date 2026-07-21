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

	"runanywhere/internal/orchestrator"
	"runanywhere/internal/sandbox"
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
	// RepoDir is the host directory mounted read-write at /app.
	RepoDir string `json:"repo_dir"`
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
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// Validate checks the parts of a spec that would otherwise fail obscurely
// later (the name becomes a directory and a socket path).
func (s *Spec) Validate() error {
	if !validName.MatchString(s.Name) {
		return fmt.Errorf("session name %q must be lowercase letters, digits, and hyphens (max 41 chars)", s.Name)
	}
	if s.RepoDir == "" {
		return fmt.Errorf("session %s has no repo dir", s.Name)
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
		ForwardPorts    []int             `json:"forward_ports"`
		SecretNames     []string          `json:"secret_names"`
		SetEnv          map[string]string `json:"set_env"`
	}{s.RepoDir, s.AllowHosts, s.AllowRegistries, s.ForwardPorts, s.SecretNames, s.SetEnv}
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
	w("  Repo      %s — mounted read-write at /app in the VM", s.RepoDir)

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

	w("")
	w("Every command later run in this session is confined to this policy;")
	w("no individual command can widen it.")
	return b.String()
}

// sandboxSpec maps the session policy onto the backend seam. secretValues
// are the resolved values for SecretNames — in memory only.
func (s *Spec) sandboxSpec(secretValues map[string]string) sandbox.Spec {
	return sandbox.Spec{
		AppName:   "session-" + s.Name,
		RepoDir:   s.RepoDir,
		Env:       secretValues,
		ExpandEnv: s.SetEnv,
		Network:   sandbox.NetworkPolicy{AllowHosts: s.AllowHosts},
	}
}

// GuestAppDir is where the repo appears inside the session VM.
const GuestAppDir = orchestrator.GuestAppDir
