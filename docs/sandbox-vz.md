# internal/sandbox/vz — the macOS backend

This backend is a light Linux VM on Apple Virtualization.framework. All
its machinery is in the binary, so the user installs nothing (the hard
constraint of the project). `runanywhere selftest` is its end-to-end
acceptance test.

## Boot sequence

1. **Base image** (image.go) — the backend downloads a stock Ubuntu cloud
   image once (about 600 MB, kept in the cache) and converts it from
   qcow2 to raw in pure Go, with Lima's qcow2 reader.
2. **Disk for each instance** (clonefile_darwin.go) — an APFS
   copy-on-write clone of the base image, so instances are cheap and
   isolated.
3. **cloud-init** (cloudinit.go) — a NoCloud seed ISO creates a user
   (host UID, ephemeral SSH key) and mounts the repo and the data
   directories through virtio-fs. The repo is always at `/app`
   (`session.GuestAppDir`). Data directories mount over it.
4. **Boot** (vm_darwin.go / vz_darwin.go) — EFI boot with virtio disk,
   net, and fs, and NAT networking. The backend finds the guest IP in the
   DHCP lease table of macOS, by MAC address (leases.go).
5. **Exec and port forwarding** (sshutil.go) — these ride an SSH
   connection to the guest, the same model that Lima uses. `dialGuest`
   reads the lease table again between connection attempts; it does not
   resolve once. Thus it follows a guest that gets a new address, and the
   boot does not stop on an old one.

## The exec path (sshutil.go)

Two facts about a command in the guest carry load, because both were
wrong in ways that broke "start the dev server, then curl it".

**A command is complete when the guest gives its exit status.**
`runGuest` drives the SSH channel directly. It does not use
`ssh.Session.Wait`, which returns only after the stdout and stderr copies
also end — and those end at channel EOF, which the guest sends only when
the *last holder of the channel's pipes* releases them. A background
process that got those pipes (a dev server; anything under `uv run`,
whose wrapper shell stays blocked in `wait()`) thus decided when the
foreground command was "complete". An exec that never returned held the
full exec queue of the session for as long as that process lived. Now the
exit status ends the command. Output still in flight gets a drain: the
drain timer restarts on each write and stops after `outputDrainGrace`
(500 ms) of silence. After that, the code detaches the writers, so
nothing can write to a caller that already heard that the command ended.

**Each exec runs in its own session.** `buildScript` puts the caller's
command line under `setsid -w`, and makes it record the pid of its
session leader under `/tmp/runanywhere-exec/`. `-w` keeps the exit status
correct (setsid waits and exits with the status of its payload). The pid
file is what the backend uses to reap a canceled exec: sshd signals only
the process that it forked, so before this change a canceled exec always
kept an orphan `bash → uv → server` tree alive. That is harmless in an
ephemeral VM, but it collects in a `--persist` box that an agent uses for
weeks. On cancel, the backend sends SIGKILL on the channel and then kills
the recorded session (`kill -KILL -<sid>`, `pkill -s`). A check that the
pid is still a session leader protects a recycled pid from a hit by
mistake. A guest without `setsid` still runs the command; only the reap
step is lost.

`Exec` is safe for parallel calls — the session daemon runs its
process-liveness probes and log tails next to the command in its queue —
so the one-way firewall latch is taken under a mutex.

## Persistent instances (`Spec.StateDir`)

A spec that names a `StateDir` owns that directory. The backend builds
the instance into it once, and attaches to it again on each boot after
that. `Close` stops the VM and deletes nothing. Without a `StateDir`,
everything above stays as it was: a throwaway directory under the cache
that `Close` removes.

The directory holds `disk.img`, `seed.iso`, `efistore.nvram`,
`console.log`, plus two files that only a durable instance needs:

- `meta.json` (instance_state.go) — the guest's **durable identity**:
  hostname, cloud-init instance-id, MAC, and the share set that its fstab
  was written for. cloud-init runs its per-instance modules once, keyed
  on the instance-id. Thus the user, `authorized_keys`, and the virtio-fs
  entries in `/etc/fstab` go into the disk on the first boot, and
  cloud-init never touches them again. A re-attach must supply that same
  identity, and must not make a new one. This includes the mount set: the
  backend compares it and refuses a mismatch, and does not boot a VM
  whose `/app` is silently absent.
- `id_ed25519` (0600) — the key that reaches the guest. The
  `authorized_keys` file is in the disk, and cloud-init will not write it
  again, so a durable box is only reachable again if the private key
  survives with it. The key sits next to the disk that it unlocks, under
  the user's own cache directory: a person who can read it can already
  read the guest filesystem next to it. Session secret **values** are not
  affected — they still never touch a disk.

**Hostname and MAC persist together.** macOS keeps old entries in
`dhcpd_leases`, and `lookupLeaseIP` also matches on the hostname as a
fallback. A re-attach with a stable hostname but a new MAC would match
the dead lease of the previous boot. When both persist, the old entry
belongs to the same client, and bootpd gives the same lease again
(verified: `selftest` attaches again at the same address).

`Close` runs `sync` in the guest before the polite ACPI stop, because the
disk will outlive the process. `Pause`/`Resume` map to the functions of
Virtualization.framework itself — the vCPUs stop, the memory stays — so a
resume needs no reboot.

### A pause that does not lose the connection

The instance holds exactly one SSH connection, and each exec, liveness
probe, and forwarded port rides it. The code used to assume that a pause
could not hurt it ("no end sends anything while the guest is frozen").
That is true only while nothing touches the box — and a **forwarded port
stays reachable from outside for the full time that the guest is
stopped**. One browser tab left open on `localhost:8080` is sufficient. A
connection tunneled then writes into a guest that cannot acknowledge
anything. The host sends again, stops after about two minutes, and the
connection that each other part of the session rides is gone. The host
listener stays open, so the symptom is a port that accepts and then
resets immediately — it reads as a broken server, not a broken tunnel —
and nothing recovered by itself, because `dialGuest` ran once at boot and
never again.

The repair has two halves, and both are necessary:

- **`Pause` closes a gate before the vCPUs stop** (`instance.forwardSSH`).
  A forwarder asks for the connection once for each accepted connection;
  it does not capture one. While the box is paused, the request is
  refused. The listener stays open, and this is intentional: a closed
  listener would give the host address to the next program that takes the
  port, and the address that a caller got must survive the pause. A
  caller thus sees a fast refusal, not a hang.
- **`Resume` dials again if the connection did not survive**
  (`reconnect`). It probes the old connection first (`true`, 5 s) and
  keeps it when it answers. If not, it dials again with the stored signer
  of the instance. It makes nothing inside the guest again — the guest
  never rebooted, so the firewall latch, the toolchain, and each managed
  process are exactly as they were.

The persistence case of `selftest` does the full sequence on a real VM:
server in the guest, forward, pause, connect through the forward, resume,
and serve again on the same address.

**Checkpoint to disk** (`SaveMachineStateToPath`) is not implemented. A
persistent instance writes Apple's own `ValidateSaveRestoreSupport`
answer to the log once at boot, so what the host reports decides the
question, not an assumption. As of macOS 15.6 / arm64 the answer is
**yes**, also with the virtio-fs share attached. Thus this is an open
opportunity, not a blocked path.

## Egress enforcement (firewall.go)

On the first `PhaseRun` command, the backend applies a deny-by-default
nftables policy inside the guest, built from
`NetworkPolicy.EgressFor(PhaseRun)` (see [sandbox](sandbox.md)). The
policy permits: loopback, established flows, `tcp sport 22` so that the
SSH control channel survives the drop, DNS to the NAT gateway, and the
resolved IPs of the allowed hostnames of the policy. The lockdown goes
one way — nothing lifts it for the life of the instance. The key is the
phase, not a registry flag, and that is what makes the lockdown apply in
each session.

The renderer **refuses** wildcard patterns; it does not skip them. It
pins resolved addresses and cannot express "any single label under
example.com". A line that shows as a grant on the approval screen, but
that enforces nothing, is worse than a session that does not start.

Known limitations (also in the known-gaps list of `CLAUDE.md`):

- **The provision phase has no firewall at all.** No ruleset applies
  before the first `PhaseRun` command, so toolchain setup and boot-time
  package installs run with no egress limit. The code computes
  `EgressFor(PhaseProvision)` and `ProvisionHosts` and then discards
  them. `selftest` makes assertions on this current behavior.
- The backend pins allowed hostnames to IPs at apply time, so CDN
  rotation in the middle of a run gets blocked. IPv4 only
  (`getent ahostsv4` / `ip daddr`).
- Open DNS to the gateway is a covert-channel risk.
- `ip daddr accept` operates at the IP level, so it approves too much:
  other domains on the same address, and each port on an allowed address.
- The nftables rules live in guest memory. Thus a persistent environment
  applies its run policy again on the first `PhaseRun` command of each
  boot. That is correct, but it means that a resume enters the provision
  phase with no firewall each time, not only once.

## Build and platform notes

- The files are split with `//go:build darwin` plus stubs (vz_stub.go,
  clonefile_other.go), so the package **compiles on each platform**. Only
  darwin gets a backend that operates.
- The binary must have a codesign with the virtualization entitlement
  (`build/vz.entitlements`). Build with `scripts/build.sh`, never with
  bare `go build`, or `Available` fails at start.

## Debugging

- `RUNANYWHERE_DEBUG_KEEP=1 runanywhere sandbox start …` keeps the state
  directory of each instance (console log, disk, and an SSH key written
  as `debug_id`) after teardown. It does not delete it.
- `runanywhere debugvm <dir>` (a hidden command) boots a sandbox around a
  local directory and runs stdin lines in it, one at a time. The line
  `:firewall host1,host2` applies the egress policy in the same way as
  the run phase.
- Guest processes rarely die with incorrect SIGILL/EIO under heavy IO
  (the disk attachment pins the cached and fsync modes, and the firewall
  apply tries again). If an install step fails with "exited without exit
  status", run it again — and record the console log with
  `RUNANYWHERE_DEBUG_KEEP` if it occurs again.
