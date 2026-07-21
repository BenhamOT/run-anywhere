package vz

import (
	"strings"
	"testing"
)

func TestRenderFirewallScriptWithAllowlist(t *testing.T) {
	script := renderFirewallScript([]string{"api.anthropic.com", "example.com"})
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
	script := renderFirewallScript(nil)
	if !strings.Contains(script, "policy drop;") {
		t.Errorf("deny-all script must still install the drop policy:\n%s", script)
	}
	for _, forbidden := range []string{"dport 53", "getent"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("deny-all script must not contain %q:\n%s", forbidden, script)
		}
	}
}
