package vz

import (
	"strings"
	"testing"

	"runanywhere/internal/egress"
)

func render(t *testing.T, hosts ...string) string {
	t.Helper()
	policy, err := egress.NewPolicy(hosts)
	if err != nil {
		t.Fatalf("NewPolicy(%v): %v", hosts, err)
	}
	script, err := renderFirewallScript(policy)
	if err != nil {
		t.Fatalf("renderFirewallScript(%v): %v", hosts, err)
	}
	return script
}

func TestRenderFirewallScriptWithAllowlist(t *testing.T) {
	script := render(t, "api.anthropic.com", "example.com")
	for _, want := range []string{
		"policy drop;",
		`oifname "lo" accept`,
		"ct state established,related accept",
		"getent ahostsv4 'api.anthropic.com'",
		"getent ahostsv4 'example.com'",
		"udp dport 53 accept",
		"tcp sport 22 accept",
		"| nft -f -",
		"command -v nft",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
}

// TestRenderFirewallScriptDenyAll: an empty allowlist means no egress at
// all — not even DNS, which would otherwise be a covert channel.
func TestRenderFirewallScriptDenyAll(t *testing.T) {
	script := render(t)
	if !strings.Contains(script, "policy drop;") {
		t.Errorf("deny-all script must still install the drop policy:\n%s", script)
	}
	for _, forbidden := range []string{"dport 53", "getent"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("deny-all script must not contain %q:\n%s", forbidden, script)
		}
	}
}

// The policy is canonicalised before it reaches the script, so the same
// allowlist spelled differently produces the same rules — and a host is
// never resolved twice.
func TestRenderFirewallScriptUsesCanonicalHosts(t *testing.T) {
	script := render(t, "API.Example.COM.", "api.example.com")
	if got := strings.Count(script, "getent ahostsv4"); got != 1 {
		t.Errorf("want 1 resolution for one host spelled two ways, got %d:\n%s", got, script)
	}
	if !strings.Contains(script, "getent ahostsv4 'api.example.com'") {
		t.Errorf("script should resolve the canonical name:\n%s", script)
	}
}

// This backend pins resolved addresses, so it cannot express a wildcard. It
// must refuse rather than quietly drop the entry: an allowlist line that
// appears on the approval screen and enforces nothing is worse than a
// session that fails to start.
func TestRenderFirewallScriptRejectsWildcards(t *testing.T) {
	policy, err := egress.NewPolicy([]string{"*.example.com"})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	script, err := renderFirewallScript(policy)
	if err == nil {
		t.Fatalf("want an error for a wildcard policy, got script:\n%s", script)
	}
	if !strings.Contains(err.Error(), "*.example.com") {
		t.Errorf("error should name the offending pattern, got: %v", err)
	}
}
