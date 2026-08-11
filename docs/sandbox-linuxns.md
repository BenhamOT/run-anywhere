# internal/sandbox/linuxns — the Linux backend

This backend is a rootless container made from kernel namespaces, with
machinery that is all inside the binary. The backend name is
`linux-rootless`. The `init` in `cmd/runanywhere` registers it for GOOS
`linux`.

The user installs nothing to use it — no Docker, no runtime, not even a
setuid helper program. That is the constraint that the whole project is
built around. Linux is also the platform where the primary user usually
is: an agent that runs in CI or on a Linux workstation.

## How an instance starts

1. **Base image.** The backend downloads a stock Ubuntu base rootfs
   (about 30 MB) once, checks it against the `SHA256SUMS` of the mirror,
   and unpacks it into the user's cache. It then *prepares* the tree: it
   installs python3, pip, curl, ca-certificates, and procps into it —
   inside a sandbox of this same backend, so that install touches nothing
   on the machine. Each sandbox on the host shares the result, read-only.
2. **Namespaces.** RunAnywhere runs itself again (`/proc/self/exe`,
   `linuxns.InitArg`) as the init of the sandbox, in new user, mount,
   pid, net, ipc, and uts namespaces. It maps one uid and one gid: the
   host user becomes uid 0 inside. That is sufficient to mount and to own
   the files of the approved repo directory, and it is nothing at all
   outside.
3. **The root.** Init puts a writable layer for this instance over the
   shared base, binds the repo at `/app` (`nosuid,nodev`), mounts a
   private `/proc`, `/dev`, `/tmp`, `/run`, and `/dev/shm`, starts
   loopback, then runs `pivot_root` and detaches the old root. After
   that, no directory entry points at the host filesystem.
4. **The control connection.** One `SOCK_STREAM` socketpair carries
   everything, with descriptors passed next to the frames: the host asks
   init to run commands and to dial in, and init asks the host to dial
   out.

## Egress: an empty namespace and one door

The network namespace of the sandbox holds loopback and nothing else — no
interface, no route, no resolver. Here, deny-by-default belongs to the
kernel, not to a firewall, and nothing that runs inside can lift it.

The single way out is a proxy that init serves on loopback: **HTTP**
(CONNECT for TLS, absolute-form for plain HTTP, which is what apt speaks)
and **SOCKS5** with hostnames. Each connection that either proxy accepts
becomes a request to the host process: "dial this host:port for me". The
host answers with a connected socket only if the approved policy permits
that name. Each command gets the proxy variables (`http_proxy`,
`HTTPS_PROXY`, `ALL_PROXY`, and the others), so the clients of the
toolchain find the proxy.

The parse of untrusted proxy traffic happens on the inside, where a bug
costs nothing that the sandbox did not already have. The decision happens
on the outside, where the policy lives. Three results follow that the vz
backend cannot give:

- **Names get a match for each connection.** The backend does not resolve
  them to addresses at the start. Thus a host whose DNS rotates in the
  middle of a session continues to operate, and a wildcard pattern
  (`*.example.com`) is enforceable here. (`Spec.Validate` still refuses
  wildcards for each session, because the vz backend cannot enforce them.
  This is what a name-aware guard was always going to unlock.)
- **The provision phase gets the same police as each other phase.** There
  is no window in which toolchain setup or a boot-time `pip install` runs
  with the full internet in reach — the known gap that the vz backend
  still has.
- **Resolution happens on the host, before anything connects.** The host
  refuses loopback and link-local addresses, whatever an approved name
  resolves to. Thus an allowlist entry can never become a route to the
  host's own services or to a cloud metadata endpoint.

The phase lockdown goes one way, as in vz: the first `PhaseRun` command
removes the provisioning hosts for the remainder of the instance's life.
This is not like a ruleset that must go into a guest: the switch applies
on the next connection.

The honest limitation is the other side of the same design: **only
clients that speak to a proxy get out.** Everything that
`internal/toolchain` drives (pip, npm, gem, apt, curl, go, uv) reads the
proxy environment. A raw TCP client that ignores it — `git://`, a
database driver, `ssh` — fails closed. It does not escape.

## What each seam obligation maps to

| `sandbox.Instance` | Here |
| --- | --- |
| `Exec` | The host passes the pipes to init with the request. The answer is the `wait(2)` status of the process, so output can never delay or hold it back. Each command leads its own session (`setsid`), so a canceled exec has a full tree to kill. |
| `ForwardPort` | A host listener that asks init for a connection *for each accepted connection*. Init dials loopback inside and passes the socket out. |
| `Pause` | `kill(-1, SIGSTOP)` from init. This reaches each process in the pid namespace and does not touch init itself. |
| `Resume` | `SIGCONT`, then a ping. The control connection cannot die from a pause here, because init continues to run. There is nothing to make again. The ping is what makes "usable again" a checked claim, not an assumption. |
| `Close` | Close the control connection, then reap init. Init is pid 1 of its own pid namespace, so its exit takes each process with it, and each mount goes with the namespace. Only the directory stays, for removal. |
| `Spec.StateDir` | The upper overlay layer of the instance. To attach again is to mount the same upper layer again. `Close` keeps it. |

A forwarded port has a gate while the sandbox is frozen, for the reason
that the seam states: it is the one part of a paused sandbox that the
outside can reach, and the gate exists to prevent a write into a stopped
process. The listener stays open, so the address survives the pause.

## Limitations to know

- **Unprivileged user namespaces must be permitted.** `Available` checks
  the sysctls that fail on real machines and names the repair in the
  error — usually `kernel.apparmor_restrict_unprivileged_userns`, which
  Ubuntu 24.04 and later set by default. A root user skips all of this.
- **Unprivileged overlayfs is necessary** (Linux 5.11+, `userxattr`).
  There is no copy fallback: a copy of the base tree for each instance
  would be slow, and a farm of hardlinks would let a write inside corrupt
  the shared base.
- **The map holds one uid and one gid.** Thus a package whose maintainer
  script chowns files to another account cannot configure. Those packages
  come in as apt *recommends* (openssh-client, dbus, the font stack), so
  the base image turns recommends off for each sandbox. With that, each
  runtime that `internal/toolchain` provisions installs correctly. A full
  repair needs `newuidmap`, which is a program to install, which is the
  one thing this project will not ask for.
- **Isolation is namespaces, not a VM.** The sandbox shares the kernel
  with the host, which is a weaker boundary than the macOS backend's. It
  is the strongest boundary available without a request that the user
  install a hypervisor, and the egress control here is stricter than
  there.
- **There is no boundary *inside* the sandbox.** One uid is mapped, so
  each process in there is uid 0 with full capabilities over the
  namespace — including over init. Code in the sandbox can thus reach
  init's control descriptor (through `/proc/1/fd`) or ptrace init. What
  that gives it is the power to **lie to the host about a command**: to
  make a false exit status, or to hold back output. It gives it nothing
  else. Each request that the host answers is either policy-checked
  (`dial-out`) or unable to make anything wider (`exec`, `dial-in`,
  `freeze`). Thus a sandbox that hostile code fully controls still cannot
  reach a host file, a host service, or a hostname that the approval
  screen did not show.

  Keep this result in view: on this backend, "the test suite passed" is a
  claim from something inside the sandbox, and a repo hostile enough to
  make a false claim can do so. Containment is the guarantee. Result
  integrity is not.
- The proxies listen on fixed loopback ports (3128, 1080) inside the
  sandbox. Nothing outside can see them, and init binds them before any
  other process exists in the namespace. But a program inside that wants
  those port numbers for itself cannot have them.
- `/dev` carries only the small set of nodes that are bind-mounted at
  boot. An unprivileged namespace cannot create more.

## Testing

Each portable part has unit tests that run on any platform: the control
protocol with its descriptor passing (`conn_unix_test.go`), the HTTP and
SOCKS5 proxies against a fake dial-out (`proxy_test.go`), script and
environment construction (`script_test.go`), and base-image extraction,
with the escape attempts that a rootfs tarball makes possible
(`rootfs_test.go`).

The end-to-end acceptance test is the shared `runanywhere selftest`,
which runs against the backend that the host has.
