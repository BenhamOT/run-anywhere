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
   virtio-fs. The repo is always at `/app` (`session.GuestAppDir`);
   data dirs mount over it.
4. **Boot** (vm_darwin.go / vz_darwin.go) — EFI boot with virtio
   disk/net/fs and NAT networking; the guest IP is discovered from
   macOS's DHCP lease table by MAC address (leases.go).
5. **Exec + port forwarding** (sshutil.go) — ride an SSH connection to
   the guest, the same model Lima uses.

## Egress enforcement (firewall.go)

When execution transitions from install (registry access) to run, the
On the first `PhaseRun` command the backend applies a deny-by-default
nftables policy inside the guest, built from
`NetworkPolicy.EgressFor(PhaseRun)` (see [sandbox](sandbox.md)): loopback,
established flows, `tcp sport 22` so the SSH control channel survives the
drop, DNS to the NAT gateway, and the resolved IPs of the policy's allowed
hostnames. The lockdown is one-way — nothing lifts it for the life of the
instance — and keying it on the phase rather than a registry flag is what
makes it fire in every session.

The renderer **refuses** wildcard patterns rather than skipping them: it
pins resolved addresses and cannot express "any single label under
example.com", and a line that reads as a grant on the approval screen
while enforcing nothing is worse than a session that fails to start.

Known limitations (also in `CLAUDE.md`'s known-gaps list):

- **The provision phase is not firewalled at all.** No ruleset is applied
  until the first `PhaseRun` command, so toolchain setup and boot-time
  package installs run with unrestricted egress — `EgressFor(PhaseProvision)`
  and `ProvisionHosts` are computed and currently discarded. `selftest`
  asserts this present-day behaviour.
- Allowed hostnames are pinned to IPs at apply time, so CDN rotation
  mid-run gets blocked; IPv4-only (`getent ahostsv4` / `ip daddr`).
- Open DNS to the gateway is a covert-channel risk.
- `ip daddr accept` is IP-granular, so it over-approves co-hosted domains
  and every port on an allowed address.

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
