package registry

import (
	"testing"

	"runanywhere/internal/toolchain"
)

// Every host in these tables is RunAnywhere-authored and rides the approval
// digest, so a typo here is a policy bug, not a test bug. MustPolicy would
// panic on a malformed entry; this proves the tables are actually exercised.
func TestTablesParse(t *testing.T) {
	for _, m := range Managers() {
		if p := Hosts(m); p.IsEmpty() {
			t.Errorf("registry hosts for %q are empty", m)
		}
	}
	if Provision().IsEmpty() {
		t.Error("provision hosts are empty")
	}
}

// An unknown package manager must deny rather than open. This is the case
// that fires if internal/toolchain grows a manager and this table does not.
func TestUnknownManagerDenies(t *testing.T) {
	p := Hosts("cargo")
	if !p.IsEmpty() {
		t.Errorf("Hosts(%q) = %v, want empty", "cargo", p.Hosts())
	}
	if p.Allow("crates.io") {
		t.Error("unknown manager allowed a host")
	}
}

// The table is keyed by toolchain.Runtime.PackageManager, so a runtime whose
// installs would otherwise silently reach nothing must be caught here.
func TestEveryRuntimePackageManagerHasHosts(t *testing.T) {
	for _, name := range toolchain.Names() {
		rt, err := toolchain.Lookup(name)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", name, err)
		}
		if rt.PackageManager == "" {
			continue
		}
		if Hosts(rt.PackageManager).IsEmpty() {
			t.Errorf("runtime %q installs with %q, which has no registry hosts", name, rt.PackageManager)
		}
	}
}

func TestPipReachesIndexAndFiles(t *testing.T) {
	p := Hosts("pip")
	for _, h := range []string{"pypi.org", "files.pythonhosted.org"} {
		if !p.Allow(h) {
			t.Errorf("pip policy denies %q", h)
		}
	}
	if p.Allow("evil.test") {
		t.Error("pip policy allowed an unrelated host")
	}
	// The wildcard must not leak the parent domain or a deeper label.
	if p.Allow("pythonhosted.org") {
		t.Error("pip policy allowed the bare parent domain")
	}
}
