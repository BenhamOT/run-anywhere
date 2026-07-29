package vz

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The files an instance keeps in its instance dir. For an ephemeral
// instance the whole directory dies with the VM; for a persistent one
// (sandbox.Spec.StateDir) it is the environment, and every boot after the
// first re-attaches to exactly these files.
const (
	diskFile     = "disk.img"
	seedFile     = "seed.iso"
	nvramFile    = "efistore.nvram"
	consoleFile  = "console.log"
	metaFile     = "meta.json"
	keyFile      = "id_ed25519"
	debugKeyFile = "debug_id"
)

// instanceMeta is a persistent instance's durable identity: what the guest
// was told about itself on the boot that built its disk. cloud-init runs
// its per-instance modules once — keyed on instance-id — so the user,
// authorized_keys and the virtio-fs entries in /etc/fstab are baked into
// the disk and never revisited. Re-attach therefore has to reproduce this
// exactly rather than generate it afresh.
type instanceMeta struct {
	// Hostname is also the DHCP lease fallback identifier (see leases.go),
	// which is why it has to survive a reboot.
	Hostname   string `json:"hostname"`
	InstanceID string `json:"instance_id"`
	// MAC has to persist with the hostname, not against it. macOS keeps
	// old entries in dhcpd_leases, so a re-attach with a fresh MAC but the
	// same hostname would match the *previous* boot's dead lease through
	// lookupLeaseIP's hostname fallback and dial an address nothing is
	// listening on. Keeping both identifiers stable makes the old entry
	// the same client's, which bootpd then re-leases.
	MAC string `json:"mac,omitempty"`
	// Mounts is the share set the guest's fstab was written for. A
	// re-attach with a different set would boot a VM whose /app silently
	// isn't there, so it is compared rather than trusted.
	Mounts  []seedMount `json:"mounts"`
	Created time.Time   `json:"created"`
}

func metaPath(dir string) string { return filepath.Join(dir, metaFile) }

func writeMeta(dir string, m *instanceMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(metaPath(dir), b, 0o600)
}

func readMeta(dir string) (*instanceMeta, error) {
	b, err := os.ReadFile(metaPath(dir))
	if err != nil {
		return nil, err
	}
	var m instanceMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("corrupt instance metadata in %s: %w", metaPath(dir), err)
	}
	if m.Hostname == "" {
		return nil, fmt.Errorf("instance metadata in %s names no hostname", metaPath(dir))
	}
	return &m, nil
}

// sameMounts reports whether two share sets are identical, order included:
// the tags are positional (data0, data1, …) so a reordering is a different
// guest fstab, not the same one spelled differently.
func sameMounts(a, b []seedMount) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
