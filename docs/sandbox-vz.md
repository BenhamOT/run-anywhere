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

## The exec path (sshutil.go)

Two things about running a command in the guest are load-bearing, because
both were wrong in ways that broke "start the dev server, then curl it".

**A command is finished when the guest says its exit status is.**
`runGuest` drives the SSH channel directly rather than using
`ssh.Session.Wait`, which returns only once the stdout/stderr copies have
also finished — and those end at channel EOF, which the guest sends only
when the *last holder of the channel's pipes* lets go. A backgrounded
process that inherited them (a dev server; anything under `uv run`, whose
wrapper shell stays blocked in `wait()`) therefore decided when the
foreground command had "finished", and an exec that never returned held the
session's whole exec queue for as long as that process lived. Now the exit
status ends the command; output still in flight gets a drain that restarts
on every write and gives up after `outputDrainGrace` (500 ms) of silence,
after which the writers are detached so nothing can write to a caller that
has already been told the command ended.

**Each exec runs in a session of its own.** `buildScript` wraps the
caller's command line in `setsid -w` and has it record its session leader's
pid under `/tmp/runanywhere-exec/`. `-w` keeps the exit status meaningful
(setsid waits and exits with the payload's status). The pid file is what a
cancelled exec is reaped with: sshd signals only the process it forked, so
before this a cancelled exec left an orphaned `bash → uv → server` tree
behind every time — harmless for an ephemeral VM, cumulative in a
`--persist` box an agent lives in for weeks. On cancel the backend sends
SIGKILL on the channel and then kills the recorded session
(`kill -KILL -<sid>`, `pkill -s`), guarded by a check that the pid is still
a session leader so a recycled pid cannot be hit by mistake. A guest
without `setsid` still runs the command; only the reaping is lost.

`Exec` is safe to call concurrently — the session daemon deliberately runs
its process-liveness probes and log tails alongside the command in its
queue — so the one-way firewall latch is taken under a mutex.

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
Virtualization.framework's own — vCPUs suspended, memory kept — so resume
needs no reboot.

### Pausing without losing the connection

The instance holds exactly one SSH connection, and every exec, liveness
probe and forwarded port rides it. A pause used to be assumed harmless to
it ("neither end sends anything while the guest is frozen"), which is true
only while nothing touches the box — and a **forwarded port is reachable
from outside the whole time the guest is stopped**. A browser tab left open
on `localhost:8080` is enough. Tunnelling such a connection writes into a
guest that cannot acknowledge anything; the host retransmits, gives up
after a couple of minutes, and the connection every other part of the
session depends on is gone. Because the host listener stays open, the
symptom is a port that accepts and instantly resets — a broken server, not
a broken tunnel — and nothing recovered on its own, since `dialGuest` ran
once at boot and never again.

Two halves fix it, and both are needed:

- **`Pause` closes a gate before the vCPUs stop** (`instance.forwardSSH`).
  A forwarder asks for the connection per accepted connection instead of
  capturing one, and while paused it is refused. The listener deliberately
  stays open: closing it would surrender the host address to whatever grabs
  the port next, and the address a caller was handed has to survive the
  pause. A caller therefore sees a fast refusal rather than a hang.
- **`Resume` re-dials if the connection did not survive** (`reconnect`).
  It probes the old one first (`true`, 5s) and keeps it when it answers;
  otherwise it dials again with the instance's stored signer. Nothing
  inside the guest is re-created — it never rebooted, so the firewall
  latch, the toolchain and every managed process are exactly as they were.

`selftest`'s persistence case does the whole sequence on a real VM:
server in the guest, forward, pause, connect through the forward, resume,
and serve again on the same address.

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

- `RUNANYWHERE_DEBUG_KEEP=1 runanywhere sandbox start …` keeps each
  instance's state dir (console log, disk, and an SSH key written as
  `debug_id`) after teardown instead of deleting it.
- `runanywhere debugvm <dir>` (hidden command) boots a sandbox around a local
  dir and executes stdin lines in it one at a time; a line
  `:firewall host1,host2` applies the egress policy the way the run phase
  would.
- Guest processes rarely die with spurious SIGILL/EIO under heavy IO (the
  disk attachment pins cached+fsync modes and the firewall apply retries).
  If an install step fails with "exited without exit status", re-run — and
  capture the console log with `RUNANYWHERE_DEBUG_KEEP` if it recurs.
