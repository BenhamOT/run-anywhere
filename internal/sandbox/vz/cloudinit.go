package vz

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/kdomanski/iso9660"
)

// guestUser is the account commands run as inside the guest. It is created
// with the host user's UID so virtio-fs file ownership lines up on both
// sides (the same trick Lima uses).
const guestUser = "runner"

// seedMount is one virtio-fs share the guest must mount at boot.
type seedMount struct {
	Tag       string
	GuestPath string
}

// renderUserData produces the cloud-init NoCloud user-data document. The
// hostname must be unique per instance: it doubles as the DHCP lease
// fallback identifier (see lookupLeaseIP).
func renderUserData(hostname, authorizedKey string, uid int, mounts []seedMount) string {
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	fmt.Fprintf(&b, "hostname: %s\n", hostname)
	b.WriteString("ssh_pwauth: false\n")
	b.WriteString("package_update: false\n")
	b.WriteString("users:\n")
	fmt.Fprintf(&b, "  - name: %s\n", guestUser)
	fmt.Fprintf(&b, "    uid: \"%d\"\n", uid)
	b.WriteString("    sudo: ALL=(ALL) NOPASSWD:ALL\n")
	b.WriteString("    shell: /bin/bash\n")
	b.WriteString("    lock_passwd: true\n")
	b.WriteString("    ssh_authorized_keys:\n")
	fmt.Fprintf(&b, "      - %s\n", strings.TrimSpace(authorizedKey))
	if len(mounts) > 0 {
		b.WriteString("mounts:\n")
		for _, m := range mounts {
			// nofail: a missing share must not hang boot in
			// emergency mode; we detect missing mounts over SSH.
			fmt.Fprintf(&b, "  - [ %q, %q, \"virtiofs\", \"defaults,nofail\", \"0\", \"0\" ]\n", m.Tag, m.GuestPath)
		}
	}
	return b.String()
}

func renderMetaData(instanceID, hostname string) string {
	return fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", instanceID, hostname)
}

// renderNetworkConfig makes the guest's DHCP client identify itself by
// MAC address instead of a DUID, so the lease shows up in macOS's
// dhcpd_leases under the hardware address we generated.
func renderNetworkConfig() string {
	return `version: 2
ethernets:
  alleths:
    match:
      name: "en*"
    dhcp4: true
    dhcp-identifier: mac
`
}

// writeSeedISO writes the NoCloud seed (volume label "cidata") that
// cloud-init in the guest reads on first boot.
func writeSeedISO(path, userData, metaData, networkConfig string) error {
	w, err := iso9660.NewWriter()
	if err != nil {
		return err
	}
	defer w.Cleanup()
	if err := w.AddFile(strings.NewReader(userData), "user-data"); err != nil {
		return err
	}
	if err := w.AddFile(strings.NewReader(metaData), "meta-data"); err != nil {
		return err
	}
	if err := w.AddFile(strings.NewReader(networkConfig), "network-config"); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := w.WriteTo(f, "cidata"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func newInstanceID() string {
	var b [8]byte
	rand.Read(b[:])
	return "iid-runanywhere-" + hex.EncodeToString(b[:])
}
