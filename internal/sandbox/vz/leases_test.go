package vz

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

const sampleLeases = `{
	name=someothervm
	ip_address=192.168.64.2
	hw_address=1,aa:bb:cc:dd:ee:ff
	identifier=1,aa:bb:cc:dd:ee:ff
	lease=0x652a1b2c
}
{
	name=runanywhere
	ip_address=192.168.64.7
	hw_address=1,f6:12:3:45:6:89
	identifier=1,f6:12:3:45:6:89
	lease=0x652a1b99
}
{
	name=selftest-ab12cd34
	ip_address=192.168.64.4
	hw_address=ff,f1:f5:dd:7f:0:2:0:0:ab:11:9d:1e:25:5:28:24:3b:d
	identifier=ff,f1:f5:dd:7f:0:2:0:0:ab:11:9d:1e:25:5:28:24:3b:d
	lease=0x6a5a5137
}
`

func writeLeases(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dhcpd_leases")
	if err := os.WriteFile(path, []byte(sampleLeases), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLookupLeaseIP checks the leading-zero quirk: macOS writes each octet
// without zero padding ("f6:12:3:45:6:89"), while net.HardwareAddr
// formats with padding ("f6:12:03:45:06:89").
func TestLookupLeaseIP(t *testing.T) {
	path := writeLeases(t)
	mac, err := net.ParseMAC("f6:12:03:45:06:89")
	if err != nil {
		t.Fatal(err)
	}
	ip, err := lookupLeaseIP(path, mac, "unrelated-host")
	if err != nil {
		t.Fatal(err)
	}
	if ip != "192.168.64.7" {
		t.Errorf("ip = %q, want 192.168.64.7", ip)
	}
}

// TestLookupLeaseIPByHostname covers the DUID case seen with Ubuntu's
// netplan: hw_address holds an opaque client identifier, so only the
// unique hostname identifies the lease.
func TestLookupLeaseIPByHostname(t *testing.T) {
	path := writeLeases(t)
	mac, _ := net.ParseMAC("6a:f3:da:2d:16:e5") // not in any hw_address field
	ip, err := lookupLeaseIP(path, mac, "selftest-ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	if ip != "192.168.64.4" {
		t.Errorf("ip = %q, want 192.168.64.4 via hostname fallback", ip)
	}
}

func TestLookupLeaseIPNoMatch(t *testing.T) {
	path := writeLeases(t)
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	ip, err := lookupLeaseIP(path, mac, "nope-never")
	if err != nil {
		t.Fatal(err)
	}
	if ip != "" {
		t.Errorf("ip = %q, want no match", ip)
	}
}

func TestLookupLeaseIPMissingFile(t *testing.T) {
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	ip, err := lookupLeaseIP(filepath.Join(t.TempDir(), "nope"), mac, "x")
	if err != nil || ip != "" {
		t.Errorf("got %q, %v; want empty and nil (file appears on first lease)", ip, err)
	}
}
