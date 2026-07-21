// Package vz is the macOS sandbox backend: a lightweight Linux VM on
// Apple Virtualization.framework, assembled from machinery bundled into
// the binary so the user installs nothing.
//
// How an instance comes up:
//
//  1. A stock Ubuntu cloud image is downloaded once and converted
//     qcow2 → raw in pure Go (Lima's qcow2 reader); per-instance disks
//     are APFS copy-on-write clones of it.
//  2. A cloud-init NoCloud seed ISO creates a user (host UID, ephemeral
//     SSH key) and mounts the repo + data dirs via virtio-fs.
//  3. The VM boots EFI with virtio disk/net/fs and NAT networking; the
//     guest IP is read from macOS's DHCP lease table by MAC address.
//  4. Exec and port forwarding ride an SSH connection to the guest —
//     the same model Lima uses.
//
// Egress policy: when execution transitions from install (registry
// access) to run, the backend applies a deny-by-default nftables policy
// inside the guest (firewall.go) — loopback, established flows, DNS to
// the NAT gateway, and the resolved IPs of the manifest's allowed
// hostnames. Remaining limitations: allowed hostnames are pinned to IPs
// at apply time (DNS rotation mid-run gets blocked), install-phase
// egress is unrestricted rather than registry-only, and open DNS to the
// gateway is a covert-channel risk.
package vz

import "runanywhere/internal/sandbox"

// New returns the macOS backend on darwin and an explanatory stub on
// other platforms.
func New() sandbox.Backend { return newPlatformBackend() }
