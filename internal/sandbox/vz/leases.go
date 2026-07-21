package vz

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// dhcpdLeasesPath is where macOS's built-in DHCP server (which backs
// Virtualization.framework NAT networking) records guest leases. Reading
// it by MAC address is how Lima and vfkit discover a VM's IP too.
const dhcpdLeasesPath = "/var/db/dhcpd_leases"

// lookupLeaseIP returns the IP the macOS NAT DHCP server assigned to our
// guest, or "" if no lease exists yet. Matching is by MAC when the guest's
// DHCP client identifies with its hardware address, with a fallback on the
// guest's unique hostname: some clients (Ubuntu's netplan by default) send
// an RFC 4361 DUID instead of the MAC, in which case bootpd records an
// opaque identifier in hw_address and only the name is recognizable.
func lookupLeaseIP(leasesPath string, mac net.HardwareAddr, hostname string) (string, error) {
	data, err := os.ReadFile(leasesPath)
	if os.IsNotExist(err) {
		return "", nil // no VM has ever leased; file appears on first lease
	}
	if err != nil {
		return "", err
	}
	want := canonicalMAC(mac.String())

	var ip, hw, name string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "{":
			ip, hw, name = "", "", ""
		case strings.HasPrefix(line, "ip_address="):
			ip = strings.TrimPrefix(line, "ip_address=")
		case strings.HasPrefix(line, "name="):
			name = strings.TrimPrefix(line, "name=")
		case strings.HasPrefix(line, "hw_address="):
			// Format: "1,aa:bb:c:dd:ee:f" — identifier type,
			// then octets without leading zeros.
			hw = strings.TrimPrefix(line, "hw_address=")
			if _, rest, found := strings.Cut(hw, ","); found {
				hw = rest
			}
		case line == "}":
			if ip == "" {
				continue
			}
			if canonicalMAC(hw) == want || (hostname != "" && name == hostname) {
				return ip, nil
			}
		}
	}
	return "", nil
}

// canonicalMAC normalizes a MAC address string so representations with and
// without leading zeros per octet compare equal. Invalid input returns "".
func canonicalMAC(s string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), ":")
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		switch len(p) {
		case 1:
			parts[i] = "0" + p
		case 2:
		default:
			return ""
		}
	}
	return strings.Join(parts, ":")
}

// String helper for error messages.
func leaseWaitError(mac net.HardwareAddr) error {
	return fmt.Errorf("VM with MAC %s never obtained a DHCP lease from macOS (check %s and that the VM booted; see the console log)", mac, dhcpdLeasesPath)
}
