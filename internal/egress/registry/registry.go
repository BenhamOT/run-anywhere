// Package registry holds the hostnames RunAnywhere-authored install and
// provisioning commands need to reach.
//
// It exists so that "this session may install packages" stops meaning "this
// session may reach the entire internet". The lists here are the expansion
// of that grant: they ride the approval digest exactly like a capability's
// hosts, so widening one is a re-approval event rather than a silent change.
//
// Two honest limits belong on the approval screen next to these names.
// First, a registry allowlist narrows *network reach*, not *code
// provenance* — an agent-chosen package still pulls arbitrary code into the
// guest, which is why the package list rides the digest separately. Second,
// several of these entries are shared CDN or blob-store front ends serving
// far more than one project's artifacts; they are the addresses the package
// managers actually use, not a claim of tight scoping.
package registry

import (
	"sort"

	"runanywhere/internal/egress"
)

// byManager maps a toolchain.Runtime.PackageManager to the hosts that
// manager fetches from. Keys must stay in step with the runtimes table in
// internal/toolchain; an unknown manager yields no hosts, which denies
// rather than opens.
//
// Go and Rust are absent on purpose: neither runtime declares a
// PackageManager today, so an entry for them would be an unenforced claim.
// Add proxy.golang.org / crates.io here when toolchain grows those
// installers, not before.
var byManager = map[string][]string{
	"pip": {
		"pypi.org",
		// Where the index sends pip for the actual artifacts. Kept as an
		// exact name rather than *.pythonhosted.org because the current
		// enforcement resolves names to IPs and cannot express a wildcard
		// — an unenforceable entry here would read as a grant while
		// silently doing nothing.
		"files.pythonhosted.org",
	},
	"npm": {
		"registry.npmjs.org",
	},
	"gem": {
		"rubygems.org",
		"index.rubygems.org",
	},
}

// provisionHosts are what the toolchain's own Setup commands reach —
// distinct from package installs, because these run for every session with
// a runtime, including ones that declared no packages and granted no
// registry access.
var provisionHosts = []string{
	// apt, for the runtimes whose Setup shells out to apt-get. Ubuntu
	// cloud images point at archive/security on amd64 and ports on arm64.
	"archive.ubuntu.com",
	"security.ubuntu.com",
	"ports.ubuntu.com",
	// The uv installer (see the python+uv runtime in internal/toolchain).
	// astral.sh serves the install script, which then pulls the release
	// binary from GitHub — a broad pair of names for one tool, and the
	// reason to prefer baking uv into a base image later.
	"astral.sh",
	"github.com",
	"objects.githubusercontent.com",
}

// Hosts returns the egress policy for one package manager's installs.
// An unrecognised manager returns an empty policy: unknown means denied.
func Hosts(packageManager string) egress.Policy {
	return egress.MustPolicy(byManager[packageManager])
}

// HostNames is Hosts as canonical strings, for approval summaries and the
// digest.
func HostNames(packageManager string) []string {
	return Hosts(packageManager).Hosts()
}

// Provision returns the egress policy the toolchain's own setup commands
// run under.
func Provision() egress.Policy {
	return egress.MustPolicy(provisionHosts)
}

// Managers lists every package manager with a registry allowlist, sorted.
// Tests use it to assert the table stays in step with internal/toolchain.
func Managers() []string {
	out := make([]string, 0, len(byManager))
	for k := range byManager {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
