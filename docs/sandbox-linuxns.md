# internal/sandbox/linuxns — the Linux backend

A rootless container built out of kernel namespaces, from machinery inside
the binary. Backend name `linux-rootless`; registered for GOOS `linux` in
`cmd/runanywhere`'s `init`.

Nothing is installed to use it — no Docker, no runtime, not even a setuid
helper — which is the constraint the whole project is built around. It is
also the platform the wedge user is most often on: an agent running in CI or
on a Linux workstation.

## How an instance comes up

1. **Base image.** A stock Ubuntu base rootfs (~30 MB) is downloaded once,
   verified against the mirror's `SHA256SUMS`, and unpacked into the user's
   cache. It is then *prepared* — python3, pip, curl, ca-certificates and
   procps installed into it — inside a sandbox of this very backend, so
   nothing about that install touches the machine. Every sandbox on the host
   shares the result read-only.
2. **Namespaces.** RunAnywhere re-execs itself (`/proc/self/exe`,
   `linuxns.InitArg`) as the sandbox's init in fresh user, mount, pid, net,
   ipc and uts namespaces. One uid and one gid are mapped: the host user
   becomes uid 0 inside. That is enough to mount and to own the approved
   repo dir's files, and it is nothing at all outside.
3. **The root.** Init overlays the shared base with this instance's own
   writable layer, binds the repo at `/app` (`nosuid,nodev`), mounts a
   private `/proc`, `/dev`, `/tmp`, `/run` and `/dev/shm`, brings up
   loopback, then `pivot_root`s and detaches the old root. After that there
   is no directory entry left pointing at the host filesystem.
4. **The control connection.** One `SOCK_STREAM` socketpair carries
   everything, with descriptors passed alongside the frames: the host asks
   init to run commands and to dial in, init asks the host to dial out.

## Egress: an empty namespace and one door

The sandbox's network namespace holds loopback and nothing else — no
interface, no route, no resolver. Deny-by-default is the kernel's here, not
a firewall's, and nothing running inside can lift it.

The single way out is a proxy init serves on loopback: **HTTP** (CONNECT for
TLS, absolute-form for plain HTTP, which is what apt speaks) and **SOCKS5**
with hostnames. Every connection either accepts becomes a "dial this
host:port for me" request to the host process, which answers with a
connected socket only if the approved policy allows that name. Proxy
variables (`http_proxy`, `HTTPS_PROXY`, `ALL_PROXY`, …) are set on every
command so the toolchain's clients find it.

Parsing untrusted proxy traffic happens on the inside, where a bug costs
nothing the sandbox did not already have. The decision happens on the
outside, where the policy lives. Three things follow that the vz backend
cannot do:

- **Names are matched per connection**, not resolved to addresses up front,
  so a host whose DNS rotates mid-session keeps working — and a wildcard
  pattern (`*.example.com`) is enforceable here. (`Spec.Validate` still
  refuses wildcards session-wide, because the vz backend cannot enforce
  them; this is what a name-aware guard was always going to unlock.)
- **The provision phase is policed like any other.** There is no window in
  which toolchain setup or a boot-time `pip install` runs with the whole
  internet reachable — the known gap that the vz backend still has.
- **Resolution happens on the host, before anything connects.** Loopback
  and link-local addresses are refused however an approved name resolves,
  so an allowlist entry can never become a route to the host's own services
  or to a cloud metadata endpoint.

The phase lockdown is one-way, as in vz: the first `PhaseRun` command drops
the provisioning hosts for the rest of the instance's life. Unlike a
ruleset that has to be applied inside a guest, the switch takes effect on
the next connection.

The honest limitation is the other side of the same coin: **only clients
that speak to a proxy get out.** Everything `internal/toolchain` drives (pip,
npm, gem, apt, curl, go, uv) reads the proxy environment. A raw TCP client
that ignores it — `git://`, a database driver, `ssh` — fails closed rather
than escaping.

## What each seam obligation maps to

| `sandbox.Instance` | Here |
| --- | --- |
| `Exec` | pipes passed to init with the request; the answer is the process's `wait(2)` status, so output can never delay or withhold it. Each command leads its own session (`setsid`), so a cancelled exec has a whole tree to kill. |
| `ForwardPort` | a host listener that asks init for a connection *per accepted connection*; init dials loopback inside and passes the socket out. |
| `Pause` | `kill(-1, SIGSTOP)` from init, which reaches every process in the pid namespace and spares init itself. |
| `Resume` | `SIGCONT`, then a ping. The control connection cannot die of a pause here — init keeps running — so there is nothing to rebuild; the ping is what makes "usable again" a checked claim rather than an assumption. |
| `Close` | close the control connection, then reap init. Init is pid 1 of its own pid namespace, so its exit takes every process with it and every mount goes with the namespace. Only the directory is left to remove. |
| `Spec.StateDir` | the instance's overlay upper layer. Re-attaching means mounting the same upper again; `Close` leaves it. |

A forwarded port is gated while frozen, for the reason the seam states: it
is the one part of a paused sandbox reachable from outside, and writing into
a stopped process is what the gate exists to prevent. The listener stays
open so the address survives the pause.

## Limitations worth knowing

- **Unprivileged user namespaces must be permitted.** `Available` checks the
  sysctls that fail on real machines and names the fix in the error —
  most often `kernel.apparmor_restrict_unprivileged_userns`, which Ubuntu
  24.04 and later set by default. Running as root skips all of it.
- **Unprivileged overlayfs is required** (Linux 5.11+, `userxattr`). There is
  no copy fallback: a per-instance copy of the base tree would be slow, and a
  hardlink farm would let a write inside corrupt the shared base.
- **One uid and one gid are mapped**, so a package whose maintainer script
  chowns to another account fails to configure. Those packages arrive as apt
  *recommends* (openssh-client, dbus, the font stack), so the base image
  turns recommends off for every sandbox — with that, every runtime
  `internal/toolchain` provisions installs cleanly. Fixing it properly needs
  `newuidmap`, which is a thing to install, which is the one thing this
  project will not ask for.
- **Isolation is namespaces, not a VM.** The kernel is shared with the host,
  which is a weaker boundary than the macOS backend's. It is the strongest
  one available without asking the user to install a hypervisor, and the
  egress story is stricter here than there.
- **There is no boundary *inside* the sandbox.** One uid is mapped, so every
  process in there is uid 0 with full capabilities over the namespace —
  including over init. Code in the sandbox can therefore reach init's
  control descriptor (through `/proc/1/fd`) or ptrace init outright, and
  what that buys it is the ability to **lie to the host about a command**:
  forge an exit status, or suppress output. It buys it nothing else. Every
  request the host answers is either policy-checked (`dial-out`) or
  incapable of widening anything (`exec`, `dial-in`, `freeze`), so a
  sandbox that has been fully taken over still cannot reach a host file, a
  host service, or a hostname the approval screen did not name.

  The consequence to hold onto: on this backend, "the test suite passed" is
  a claim made by something inside the sandbox, and a repo hostile enough to
  forge it can. Containment is the guarantee; result integrity is not.
- The proxies listen on fixed loopback ports (3128, 1080) inside the
  sandbox. Nothing outside can see them and init binds them before any other
  process exists in the namespace, but a program inside that wants those
  port numbers for itself cannot have them.
- `/dev` carries only the handful of nodes bind-mounted at boot; an
  unprivileged namespace cannot create more.

## Testing

Everything portable is unit-tested and runs on any platform: the control
protocol including descriptor passing (`conn_unix_test.go`), the HTTP and
SOCKS5 proxies against a fake dial-out (`proxy_test.go`), script and
environment construction (`script_test.go`), and base-image extraction
including the escape attempts a rootfs tarball makes possible
(`rootfs_test.go`).

The end-to-end acceptance test is the shared `runanywhere selftest`, which
runs against whichever backend the host has.
