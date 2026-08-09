// Package session implements persistent sandbox sessions: one sandbox held
// by a background daemon across CLI invocations, so an agent can boot once and
// exec repeatedly (build, test, read the failure, retry) without paying a
// fresh sandbox per command.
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
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"runanywhere/internal/capability"
	"runanywhere/internal/egress"
	"runanywhere/internal/egress/registry"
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
	// internal/toolchain). Picking a runtime grants no capability of its
	// own: its setup commands are RunAnywhere-authored constants run once
	// with install-phase egress before the first user command, so Runtime
	// is excluded from the approval digest, like the name and timeouts.
	// One exception: when Packages are declared the runtime selects the
	// package manager that resolves those approved names, so Digest folds
	// that manager in (see Digest) — an approved `pip install requests`
	// must not be startable as `npm install requests` under one digest.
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
	// Capabilities are named agent capabilities this session grants — e.g.
	// "email-gmail" (see internal/capability). Each expands into an egress
	// allowlist scoped to that service plus the secret names its connector
	// reads: EffectiveHosts and EffectiveSecretNames fold that expansion
	// into the enforced policy, and both the names and their expansion ride
	// the approval summary and the digest. A capability grants egress and a
	// secret, so a spec that names any is never zero-grant.
	Capabilities []string `json:"capabilities,omitempty"`
	// Persist keeps the environment's guest disk when the session stops,
	// so `sandbox resume` re-attaches to the same box instead of booting a
	// fresh one — what a long-lived agent environment needs, and what an
	// ephemeral code sandbox must not have. It widens nothing the session
	// can reach, but it is a grant all the same: everything the session
	// installs, downloads or writes outlives the human's attention, and a
	// repo-less session's scratch workspace stops being scratch. So it
	// rides the approval summary and the digest, and makes a spec
	// non-zero-grant.
	//
	// The disk is bound to the digest that created it: a session whose
	// policy differs is refused rather than allowed to re-attach, so state
	// written under one approved policy is never handed to another.
	Persist bool `json:"persist,omitempty"`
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

// validEnvName is the alphabet for secret names and SetEnv keys. They are
// environment variable names, so this is the natural alphabet — the
// restriction costs nothing legitimate and closes a real hole: both are
// rendered into the approval summary's fixed label layout, where a crafted
// "name" containing a newline writes its own approval lines.
var validEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// maxRepoDirLen bounds RepoDir; beyond any real path, and a summary line
// nobody can read is a summary nobody approved.
const maxRepoDirLen = 4096

// validateRenderable refuses control and invisible characters in a string
// destined for the approval summary. Render() writes user-controlled
// strings into a fixed label layout with no escaping, and its output goes
// to a terminal and into MCP tool text — so a newline forges rows, an ANSI
// escape rewrites rows already printed, and a bidi override (U+202A–U+202E,
// U+2066–U+2069, all category Cf) makes "allow evil.example" read
// right-to-left as something else. The project already applied exactly this
// reasoning to hostnames (egress.canonName refuses non-ASCII); this closes
// the same gap for the other fields on the same screen — at the source, so
// terminal, MCP and GUI are all covered at once.
func validateRenderable(field, s string) error {
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return fmt.Errorf("%s contains a control or invisible character (U+%04X) — the approval summary must read exactly as it will be enforced", field, r)
		}
	}
	return nil
}

// ValidateName checks a session name against the one alphabet a name must
// satisfy everywhere it is used. A name becomes a directory under the
// session root, a socket path, and a URL path segment, so this is a
// filesystem guard as much as an ergonomic one: any surface that turns
// caller input into a session path (the CLI, the MCP server, the UI
// server) must call this before touching the filesystem — a router's
// wildcard blocks a literal "/" but not "..".
func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("session name %q must be lowercase letters, digits, and hyphens (max 41 chars)", name)
	}
	return nil
}

// Validate checks the parts of a spec that would otherwise fail obscurely
// later (the name becomes a directory and a socket path).
func (s *Spec) Validate() error {
	if err := ValidateName(s.Name); err != nil {
		return err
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
	// The remaining fields reach Render() — the one human gate this
	// product has — so what cannot render legibly is refused here, for
	// every surface at once. See validateRenderable.
	if s.RepoDir != "" {
		if len(s.RepoDir) > maxRepoDirLen {
			return fmt.Errorf("repo dir is %d bytes — longer than any real path, and the approval summary must stay readable", len(s.RepoDir))
		}
		if err := validateRenderable("repo dir", s.RepoDir); err != nil {
			return err
		}
		// Clean-stable: a path that re-spells itself under filepath.Clean
		// can read as one directory and mount another.
		if filepath.Clean(s.RepoDir) != s.RepoDir {
			return fmt.Errorf("repo dir %q is not a clean path — spell it as %q", s.RepoDir, filepath.Clean(s.RepoDir))
		}
	}
	for _, name := range s.SecretNames {
		if !validEnvName.MatchString(name) {
			return fmt.Errorf("secret name %q must be an environment variable name: letters, digits, and underscores, not starting with a digit (max 64 chars)", name)
		}
	}
	for k, v := range s.SetEnv {
		if !validEnvName.MatchString(k) {
			return fmt.Errorf("env key %q must be an environment variable name: letters, digits, and underscores, not starting with a digit (max 64 chars)", k)
		}
		if err := validateRenderable(fmt.Sprintf("env value for %s", k), v); err != nil {
			return err
		}
	}
	if err := capability.Validate(s.Capabilities); err != nil {
		return err
	}
	// Canonicalise in place for the same reason as the allowlist below: the
	// digest must pin the grants, not their spelling.
	s.Capabilities = capability.Canonical(s.Capabilities)
	// Canonicalise the allowlist in place, so Digest, Render, and the
	// backend can never disagree about what was approved: "API.Example.Com"
	// and "api.example.com" must be one policy and one digest, not two.
	policy, err := egress.NewPolicy(s.AllowHosts)
	if err != nil {
		return err
	}
	for _, p := range policy.Patterns() {
		if p.Wildcard() {
			// The language parses wildcards because a name-aware
			// enforcement layer will use them; today's backend resolves
			// names to addresses and cannot. Refuse rather than accept a
			// grant that would appear on the approval screen and enforce
			// nothing.
			return fmt.Errorf("egress host %q: wildcards are not supported yet — list the exact hostnames this session needs", p)
		}
	}
	s.AllowHosts = policy.Hosts()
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
// secrets, no host directory, no forwarded ports, and nothing that
// outlives the session — only a scratch workspace RunAnywhere creates and
// removes itself. Zero-grant sessions may start without the digest
// ceremony; anything above zero-grant keeps it in full. (Forwarded ports
// count as a grant: they let sandboxed code serve on the user's
// localhost. Packages count too: they pull agent-chosen code into the
// guest over the network. So does persistence: it leaves a durable box on
// the machine that outlives the human's attention.)
func (s *Spec) ZeroGrant() bool {
	return s.RepoDir == "" &&
		len(s.AllowHosts) == 0 &&
		!s.AllowRegistries &&
		len(s.Packages) == 0 &&
		len(s.SecretNames) == 0 &&
		len(s.Capabilities) == 0 &&
		len(s.ForwardPorts) == 0 &&
		!s.Persist
}

// EffectiveHosts is the full egress allowlist the session actually runs
// under: the explicit AllowHosts plus every host contributed by its
// Capabilities, deduped and sorted. This is what sandboxSpec hands the
// firewall, so a capability's scoped hosts are genuinely enforced.
func (s *Spec) EffectiveHosts() []string {
	capHosts, _ := capability.Expand(s.Capabilities)
	return unionSorted(s.AllowHosts, capHosts)
}

// EffectiveSecretNames is every secret the session injects: the explicit
// SecretNames plus those its Capabilities read, deduped and sorted. Secret
// resolution and the daemon's env-injection loop use this, not the raw
// SecretNames, so a capability's credential reaches the guest.
func (s *Spec) EffectiveSecretNames() []string {
	_, capSecrets := capability.Expand(s.Capabilities)
	return unionSorted(s.SecretNames, capSecrets)
}

// unionSorted merges two string slices, deduped and sorted. It returns nil
// for an empty union so a capability-free spec's effective set is identical
// to its explicit set.
func unionSorted(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, v := range a {
		set[v] = struct{}{}
	}
	for _, v := range b {
		set[v] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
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

// Digest fingerprints the approval-relevant parts of a spec: `sandbox
// preflight` reports it, the human approves the rendered summary, and
// `sandbox start --approved=<digest>` refuses to boot if the policy
// changed since it was shown. The name and idle timeout are operational
// knobs, not policy, and are excluded — renaming a session must not require
// re-approval.
//
// The runtime is excluded too — with one carve-out. When packages are
// declared, the runtime selects the package manager that resolves those
// approved names ("requests" is a different package under pip, npm, and
// gem), so the manager is folded into the digest: an approved `pip install
// requests` cannot silently become `npm install requests` under the same
// digest. A same-manager runtime swap (python3 ↔ python+uv, both pip) still
// leaves the digest unchanged.
//
// Registry access rides the digest the way capabilities do: by the flag AND
// by its expansion (see RegistryHosts). Once "registries" means a concrete
// list of hosts rather than "all egress", editing that list changes what was
// granted, so it has to force re-approval.
//
// Persistence rides it too, and does double duty there: the digest is what a
// durable environment's guest disk is bound to, so re-attaching that disk
// under any other policy is refused (see launch.go). That is what stops
// state written under a wide grant from being read back by a session
// approved under a narrow one.
func (s *Spec) Digest() string {
	// Only relevant when packages ride the digest; empty otherwise so a
	// runtime change on a package-less spec still needs no re-approval.
	var packageManager string
	if len(s.Packages) > 0 {
		rt, _ := toolchain.Lookup(s.Runtime) // validated before Digest is used
		packageManager = rt.PackageManager
	}
	// Capabilities ride the digest by name AND by expansion: folding the
	// names distinguishes two equally-scoped capabilities, and folding the
	// expanded hosts/secrets means editing what a capability grants (adding
	// a host to email-gmail) changes the digest and forces re-approval.
	// Canonicalised here as well as in Validate, so a spec built in code
	// cannot produce a digest that disagrees with the one a human approved.
	capNames := capability.Canonical(s.Capabilities)
	capHosts, capSecrets := capability.Expand(s.Capabilities)
	// The allowlist is folded in canonical form so that re-spelling a host
	// is not a policy change. Validate has normally already done this in
	// place; doing it again here means a spec built in code — a test, a
	// future caller — cannot produce a digest that disagrees with the one
	// the human approved.
	allowHosts := s.AllowHosts
	if policy, err := egress.NewPolicy(allowHosts); err == nil {
		allowHosts = policy.Hosts()
	}
	payload := struct {
		RepoDir         string            `json:"repo_dir"`
		AllowHosts      []string          `json:"allow_hosts"`
		AllowRegistries bool              `json:"allow_registries"`
		RegistryHosts   []string          `json:"registry_hosts"`
		Packages        []string          `json:"packages"`
		PackageManager  string            `json:"package_manager"`
		ForwardPorts    []int             `json:"forward_ports"`
		SecretNames     []string          `json:"secret_names"`
		SetEnv          map[string]string `json:"set_env"`
		Capabilities    []string          `json:"capabilities"`
		CapHosts        []string          `json:"cap_hosts"`
		CapSecrets      []string          `json:"cap_secrets"`
		Persist         bool              `json:"persist"`
	}{s.RepoDir, allowHosts, s.AllowRegistries, s.RegistryHosts(), s.Packages, packageManager, s.ForwardPorts, s.SecretNames, s.SetEnv, capNames, capHosts, capSecrets, s.Persist}
	b, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("session digest: %v", err)) // plain data; cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// Render is the human-readable approval summary for a session — the single
// source of what a human sees before granting a session its policy.
func (s *Spec) Render() string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("Sandbox session %q wants:", s.Name)
	w("")
	if s.RepoDir != "" {
		w("  Repo      %s — mounted read-write at /app in the sandbox", s.RepoDir)
	} else if s.Persist {
		w("  Workspace a folder RunAnywhere creates for this environment —")
		w("            no host directory is shared, and it is kept between runs")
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

	// Capabilities are the headline grant of an agent-in-a-box: a named
	// bundle of scoped egress + secrets. Render each with its summary,
	// scopes, and the secret it needs; the Network and Secrets lines below
	// then show the effective union the guest is actually confined to.
	if len(s.Capabilities) > 0 {
		w("  Capabilities")
		for _, name := range s.Capabilities {
			c, err := capability.Lookup(name)
			if err != nil {
				w("            %s — (unknown)", name)
				continue
			}
			w("            %s — %s", c.Name, c.Summary)
			if len(c.Scopes) > 0 {
				w("              scopes: %s", strings.Join(c.Scopes, "; "))
			}
			if len(c.SecretNames) > 0 {
				w("              needs secret: %s", strings.Join(c.SecretNames, ", "))
			}
		}
	}

	hosts := s.EffectiveHosts()
	if len(hosts) > 0 {
		w("  Network   %s — everything else denied", strings.Join(hosts, ", "))
	} else {
		w("  Network   none — all egress denied")
	}
	// Registry egress is a separate, narrower line rather than a caveat on
	// the one above, because it now grants a specific list of hosts instead
	// of switching the firewall off. What it does NOT narrow is worth
	// spelling out: the packages themselves are still agent-chosen code
	// entering the VM, which is why the package list is approved separately.
	if s.AllowRegistries {
		if regHosts := s.RegistryHosts(); len(regHosts) > 0 {
			w("  Installs  %s — reachable all session so packages can be", strings.Join(regHosts, ", "))
			w("            installed at any time (they run code inside the sandbox)")
		} else {
			w("  Installs  allowed, but runtime %q has no package manager, so this", rt.Name)
			w("            grants no additional network access")
		}
	}

	if secretNames := s.EffectiveSecretNames(); len(secretNames) > 0 {
		w("  Secrets   %s — injected as env vars, values never on disk", strings.Join(secretNames, ", "))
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
	// Persistence changes what "stops" means everywhere below, so it is
	// stated before the timers rather than as a footnote to them.
	if s.Persist {
		w("  Storage   this environment's disk is KEPT when it stops — everything")
		w("            it installs, downloads or writes stays on your machine and")
		w("            is there again on `sandbox resume %s`.", s.Name)
		w("            Removed only by `sandbox destroy %s`.", s.Name)
		// A durable box can be given long-running work, and work marked to
		// autostart runs on every boot with nobody watching. That widens
		// nothing — a managed process is confined to this same policy, which
		// is why it is not in the digest — but it is a fact about what this
		// environment can become, so it is said here rather than discovered.
		w("  Processes it can be given named long-running processes (a server, a")
		w("            worker), and any marked to autostart run again every time")
		w("            it boots. They are confined to this same policy.")
	}
	// The idle line has to account for those processes: a box with work in it
	// is not idle, and saying it "stops by itself after 30m without a
	// command" would be a promise the daemon deliberately no longer keeps.
	switch idle := s.Idle(); {
	case idle > 0 && s.Persist:
		w("  Idle      parks itself after %s with no command and nothing running,", idle)
		w("            disk kept")
	case idle > 0:
		w("  Idle      stops by itself after %s with no command and nothing running", idle)
	default:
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
// workspace when the spec has none. stateDir is where a persistent
// environment's guest disk lives, and empty for an ephemeral session — the
// backend reads nothing else out of it. The runtime's env rides ExpandEnv
// alongside SetEnv (SetEnv wins on a key collision, so a session can
// still override e.g. a venv location).
func (s *Spec) sandboxSpec(secretValues map[string]string, appDir, stateDir string) sandbox.Spec {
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
		StateDir:  stateDir,
		Network: sandbox.NetworkPolicy{
			AllowHosts:      s.EffectiveHosts(),
			AllowRegistries: s.AllowRegistries,
			RegistryHosts:   s.RegistryHosts(),
			ProvisionHosts:  registry.Provision().Hosts(),
		},
	}
}

// RegistryHosts is the expansion of this spec's registry grant: the hosts
// its package manager fetches from, or none when the spec installs nothing.
// Like a capability's hosts, the expansion — not just the boolean — rides
// the approval summary and the digest, so editing what "registries" reaches
// forces re-approval.
func (s *Spec) RegistryHosts() []string {
	if !s.AllowRegistries && len(s.Packages) == 0 {
		return nil
	}
	rt, err := toolchain.Lookup(s.Runtime)
	if err != nil {
		return nil // an invalid runtime fails earlier, in Validate
	}
	return registry.HostNames(rt.PackageManager)
}

// GuestAppDir is where the workspace (repo checkout or scratch dir)
// appears inside the session VM. The vz backend mounts to the same path
// (its guestAppDir constant); keep them in sync.
const GuestAppDir = "/app"
