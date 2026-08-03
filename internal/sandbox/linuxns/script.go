package linuxns

import (
	"fmt"
	"sort"
	"strings"

	"runanywhere/internal/sandbox"
)

// guestAppDir is where the repo bind mount appears inside the sandbox. Kept
// in sync with session.GuestAppDir and the vz backend's constant.
const guestAppDir = "/app"

// The sandbox runs as uid 0 mapped from the host user, so the home directory
// is root's. Toolchain state (venvs, npm prefixes, module caches) hangs off
// $HOME by way of Spec.ExpandEnv, which puts it on the instance's own upper
// layer rather than the /app bind mount — the same rule the vz backend
// follows, for the same reason.
const (
	guestHome = "/root"
	guestUser = "root"
	// guestPath is spelled out because a command here has no login shell to
	// inherit one from. /usr/local/bin comes first: it is where the sudo
	// shim lives (see rootfs preparation).
	guestPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// buildScript wraps a command for the sandbox shell: run from the app dir
// with the expandable environment exported.
//
// Only Spec.ExpandEnv is exported here, because only it needs the guest
// shell to expand a "$HOME/..." value. Literal environment — which is where
// secret values live — is handed to the process directly instead of written
// into a command line, so a secret never appears in anyone's argv, on the
// host or inside the sandbox.
//
// A key that appears in both loses its expandable form: the literal value is
// already in the process environment, and re-exporting the expandable one
// would let a runtime's default quietly override the session's own setting.
func buildScript(spec sandbox.Spec, cmd sandbox.Command) string {
	literal := mergedEnv(spec.Env, cmd.ExtraEnv)
	var b strings.Builder
	b.WriteString(`export PATH="$HOME/.local/bin:$PATH"` + "\n")
	fmt.Fprintf(&b, "cd %s || exit 97\n", shellQuote(guestAppDir))
	for _, k := range sortedKeys(spec.ExpandEnv) {
		if _, shadowed := literal[k]; shadowed {
			continue
		}
		fmt.Fprintf(&b, "export %s\n", shellQuoteExpand(k+"="+spec.ExpandEnv[k]))
	}
	b.WriteString(cmd.Shell)
	b.WriteString("\n")
	return b.String()
}

// execEnv is the literal environment one command runs with: the sandbox's
// own baseline, the proxy variables that are the only route out, then the
// spec's environment (secrets) and the command's overlay.
//
// The session's own values are applied last on purpose. A session that
// overrides a proxy variable loses its network rather than gaining any — the
// namespace has no other route out — so precedence here can follow the
// caller without weakening anything.
func execEnv(spec sandbox.Spec, cmd sandbox.Command, proxy proxyEnv) []string {
	env := map[string]string{
		"HOME":    guestHome,
		"USER":    guestUser,
		"LOGNAME": guestUser,
		"SHELL":   "/bin/bash",
		"PATH":    guestPath,
		"TERM":    "dumb",
		"LANG":    "C.UTF-8",
		// Debian tooling asks questions of a terminal that is not there.
		"DEBIAN_FRONTEND": "noninteractive",
	}
	for k, v := range proxy.vars() {
		env[k] = v
	}
	for k, v := range mergedEnv(spec.Env, cmd.ExtraEnv) {
		env[k] = v
	}
	out := make([]string, 0, len(env))
	for _, k := range sortedKeys(env) {
		out = append(out, k+"="+env[k])
	}
	return out
}

// proxyEnv points every proxy-aware client inside the sandbox at the
// loopback listeners init serves. Zero ports mean no proxy is running, and
// the environment is left empty — there is nothing to point at.
type proxyEnv struct {
	HTTPPort  int
	SOCKSPort int
}

func (p proxyEnv) vars() map[string]string {
	vars := map[string]string{}
	if p.HTTPPort > 0 {
		addr := fmt.Sprintf("http://127.0.0.1:%d", p.HTTPPort)
		// Both spellings: tools disagree about which they read, and one
		// that reads neither simply has no network.
		for _, k := range []string{"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"} {
			vars[k] = addr
		}
		vars["no_proxy"] = "localhost,127.0.0.1,::1"
		vars["NO_PROXY"] = vars["no_proxy"]
	}
	if p.SOCKSPort > 0 {
		addr := fmt.Sprintf("socks5h://127.0.0.1:%d", p.SOCKSPort)
		vars["all_proxy"] = addr
		vars["ALL_PROXY"] = addr
	}
	return vars
}

func mergedEnv(base, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// shellQuote single-quotes s for POSIX sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteExpand double-quotes s, escaping everything except $ so
// variable references like $HOME still expand inside the sandbox.
func shellQuoteExpand(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return `"` + s + `"`
}
