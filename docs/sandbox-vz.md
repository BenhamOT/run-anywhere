# internal/sandbox/vz — the macOS backend

A lightweight Linux VM on Apple Virtualization.framework, assembled from
machinery bundled into the binary so the user installs nothing (the
project's hard constraint). This is the only real backend so far;
`runanywhere selftest` is its end-to-end acceptance test.

## Boot sequence

1. **Base image** (image.go) — a stock Ubuntu cloud image is downloaded
   once (~600 MB, cached) and converted qcow2 → raw in pure Go using
   Lima's qcow2 reader.
2. **Per-instance disk** (clonefile_darwin.go) — an APFS copy-on-write
   clone of the base image, so instances are cheap and isolated.
3. **cloud-init** (cloudinit.go) — a NoCloud seed ISO creates a user
   (host UID, ephemeral SSH key) and mounts the repo + data dirs via
   virtio-fs. The repo is always at `/app` (`orchestrator.GuestAppDir`);
   data dirs mount over it.
4. **Boot** (vm_darwin.go / vz_darwin.go) — EFI boot with virtio
   disk/net/fs and NAT networking; the guest IP is discovered from
   macOS's DHCP lease table by MAC address (leases.go).
5. **Exec + port forwarding** (sshutil.go) — ride an SSH connection to
   the guest, the same model Lima uses.

## Egress enforcement (firewall.go)

When execution transitions from install (registry access) to run, the
backend applies a deny-by-default nftables policy inside the guest:
loopback, established flows, DNS to the NAT gateway, and the resolved
IPs of the manifest's allowed hostnames. Known limitations (also in the
README): allowed hostnames are pinned to IPs at apply time (CDN rotation
mid-run gets blocked), install-phase egress is unrestricted rather than
registry-only, and open DNS to the gateway is a covert-channel risk.

## Build & platform notes

- Files are split with `//go:build darwin` plus stubs (vz_stub.go,
  clonefile_other.go) so the package **compiles on every platform**;
  only darwin gets a working backend.
- The binary must be codesigned with the virtualization entitlement
  (`build/vz.entitlements`) — build with `scripts/build.sh`, never bare
  `go build`, or `Available` fails at startup.

## Debugging

`RUNANYWHERE_DEBUG_KEEP=1` keeps instance state dirs; the hidden
`runanywhere debugvm <dir>` command boots a VM around a local dir and
gives an interactive exec loop (`:firewall host1,host2` applies the run
phase egress policy). Details in the README's Development section.
