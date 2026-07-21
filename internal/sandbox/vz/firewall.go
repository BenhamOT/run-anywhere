package vz

import (
	"fmt"
	"strings"
)

// renderFirewallScript returns a root shell script that applies the
// runtime egress policy inside the guest: deny all outbound traffic
// except loopback, established connections (which keeps our SSH control
// channel and port forwards alive), DNS to the NAT gateway, and the
// resolved addresses of the manifest's allowed hostnames.
//
// Hostnames are resolved in-guest at apply time and pinned as IPs. This is
// deliberate and legible, with a known limitation: a host whose DNS
// rotates to a new IP mid-run will be blocked until restart. DNS stays
// open (to the gateway only) so allowed hosts keep resolving; note that
// this leaves DNS itself as a covert-channel risk to close later with an
// in-guest resolver policy.
//
// The script installs nftables first if the image lacks it — it runs
// while egress is still permissive, before the drop policy lands.
func renderFirewallScript(allowHosts []string) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	b.WriteString("export DEBIAN_FRONTEND=noninteractive\n")
	b.WriteString("command -v nft >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq nftables) >/dev/null\n")

	if len(allowHosts) > 0 {
		b.WriteString(`GW=$(ip -4 route show default | awk '{print $3; exit}')` + "\n")
		b.WriteString("ADDRS=\"\"\n")
		for _, h := range allowHosts {
			fmt.Fprintf(&b, "ADDRS=\"$ADDRS $(getent ahostsv4 %s | awk '{print $1}' | sort -u)\"\n", shellQuote(h))
		}
	}

	b.WriteString("{\n")
	b.WriteString("echo 'flush ruleset'\n")
	b.WriteString("echo 'table inet runanywhere {'\n")
	b.WriteString("echo 'chain output {'\n")
	b.WriteString("echo 'type filter hook output priority 0; policy drop;'\n")
	b.WriteString(`echo 'oifname "lo" accept'` + "\n")
	b.WriteString("echo 'ct state established,related accept'\n")
	// The SSH control channel predates the ruleset, so conntrack may
	// not classify it as established when the drop policy lands; sshd's
	// replies (source port 22) must survive unconditionally or we lose
	// the ability to manage — or even stop — the sandbox.
	b.WriteString("echo 'tcp sport 22 accept'\n")
	if len(allowHosts) > 0 {
		b.WriteString(`[ -n "$GW" ] && echo "ip daddr $GW udp dport 53 accept"` + "\n")
		b.WriteString(`[ -n "$GW" ] && echo "ip daddr $GW tcp dport 53 accept"` + "\n")
		b.WriteString("for ip in $ADDRS; do echo \"ip daddr $ip accept\"; done\n")
	}
	b.WriteString("echo '}'\n")
	b.WriteString("echo '}'\n")
	b.WriteString("} | nft -f -\n")
	return b.String()
}

// DebugFirewallScript exposes the rendered policy script for the hidden
// `debugvm` command. Debug/diagnostic use only.
func DebugFirewallScript(allowHosts []string) string {
	return renderFirewallScript(allowHosts)
}
