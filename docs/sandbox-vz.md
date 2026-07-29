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
   the guest, the same model Lima uses. `dialGuest` re-reads the lease
   table between connection attempts rather than resolving once, so a
   guest that lands on a new address is followed instead of stranding the
   boot on a stale one.

## Persistent instances (`Spec.StateDir`)

A spec that names a `StateDir` owns that directory: the instance is built
into it once and re-attached to it on every boot after, and `Close` stops
the VM without deleting anything. Without one, everything above stays
exactly as it was — a throwaway dir under the cache that `Close` removes.

The directory holds `disk.img`, `seed.iso`, `efistore.nvram`,
`console.log`, plus two files only a durable instance needs:

- `meta.json` (instance_state.go) — the guest's **durable identity**:
  hostname, cloud-init instance-id, MAC, and the share set its fstab was
  written for. cloud-init runs its per-instance modules once, keyed on
  instance-id, so the user, `authorized_keys` and the virtio-fs entries in
  `/etc/fstab` are baked into the disk on the first boot and never
  revisited. Re-attach has to reproduce that identity rather than generate
  a new one — including the mount set, which is compared and refused on a
  mismatch instead of booting a VM whose `/app` silently isn't there.
- `id_ed25519` (0600) — the key that reaches the guest. Because
  `authorized_keys` is baked into the disk and cloud-init will not rewrite
  it, a durable box is only reachable again if the private key survives
  with it. It sits beside the disk it unlocks, under the user's own cache
  dir: anyone who can read it can already read the guest filesystem next
  to it. Session secret **values** are unaffected — they still never touch
  disk.

**Hostname and MAC persist together.** macOS keeps old entries in
`dhcpd_leases`, and `lookupLeaseIP` falls back to matching on hostname; a
re-attach with a stable hostname but a fresh MAC would match the previous
boot's dead lease. Keeping both makes the old entry the same client's,
which bootpd then re-leases (verified: `selftest` re-attaches to the same
address).

`Close` runs `sync` in the guest before the polite-ACPI stop, since the
disk is about to outlive the process. `Pause`/`Resume` map to
Virtualization.framework's own — vCPUs suspended, memory kept, SSH
control channel intact (nothing is closed, and neither end sends while
the guest is frozen), so resume needs no reboot.

**Checkpointing to disk** (`SaveMachineStateToPath`) is not implemented.
A persistent instance logs Apple's own
`ValidateSaveRestoreSupport` answer once at boot, so the question is
settled by what the host reports rather than by assumption — as of
macOS 15.6 / arm64 it answers **yes** even with the virtio-fs share
attached, so this is an open opportunity, not a blocked path.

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
- nftables rules live in guest memory, so a persistent environment
  re-applies its run policy on the first `PhaseRun` command of every boot
  — correct, but it means a resume re-enters the unfirewalled provision
  phase above each time rather than only once.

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
