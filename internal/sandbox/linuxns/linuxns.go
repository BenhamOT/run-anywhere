// Package linuxns is the Linux sandbox backend: a rootless container
// assembled out of kernel namespaces, from machinery inside the binary so
// the user installs nothing — no Docker, no runtime, no setuid helper.
//
// How an instance comes up:
//
//  1. A stock Ubuntu base rootfs is downloaded once (~30 MB, checksum
//     verified against the mirror's SHA256SUMS), extracted into the user's
//     cache, and prepared once — python3, curl and ca-certificates are
//     installed into it inside a sandbox of this very backend, so a later
//     zero-grant session can run Python with no network at all.
//  2. RunAnywhere re-execs itself as the sandbox's init (RunInit) in fresh
//     user, mount, pid, net, ipc and uts namespaces. A single uid/gid
//     mapping puts the host user at uid 0 inside, which is what makes the
//     approved repo dir writable without any privilege on the host.
//  3. Init builds the root: an overlayfs of the shared base (read-only)
//     plus this instance's own upper dir, the repo bound at /app, a private
//     /proc, /dev, /tmp and /run — then pivot_roots into it, so nothing of
//     the host filesystem is reachable at all.
//  4. Exec, port forwarding and egress all ride one SOCK_STREAM socketpair
//     between the host process and init (proto.go). The host asks init to
//     run commands and to dial in; init asks the host to dial out.
//
// # Egress
//
// The sandbox's network namespace is empty: it has loopback and nothing
// else. There is no route, no interface and no resolver, so no packet
// leaves it — deny-by-default is the kernel's, not a firewall's, and
// nothing running inside can lift it.
//
// The one way out is a proxy (HTTP CONNECT and SOCKS5) that init serves on
// loopback inside, and every connection it accepts becomes a "dial this
// host:port for me" request to the host process, which answers it only if
// the session's approved policy allows that *name* — see instance.dialOut.
// Three things follow, all of them things the vz backend cannot do:
//
//   - The policy is enforced by name per connection, not by resolving
//     names to addresses up front, so a host whose DNS rotates mid-session
//     keeps working and a wildcard pattern is enforceable.
//   - The provision phase is policed like any other. There is no window
//     during which toolchain setup or a boot-time `pip install` runs with
//     the whole internet reachable.
//   - Resolution happens on the host, where addresses can be checked before
//     anything connects: loopback and link-local are refused however an
//     approved name resolves, so an allowlist entry can never become a
//     route to the host's own services or a cloud metadata endpoint.
//
// The honest limitation is the other side of the same coin: only clients
// that speak to a proxy get out, so proxy-aware tooling (pip, npm, gem,
// apt, curl, go, uv — everything the toolchain drives) works, and a raw TCP
// client that ignores the proxy environment fails closed rather than
// silently escaping.
//
// # What one mapped uid costs
//
// Everything in the sandbox is uid 0 of the same user namespace, so there is
// no boundary *inside* it: code there has full capabilities over the
// namespace, including over init, whose control descriptor is reachable
// through /proc/1/fd. What that buys hostile code is the ability to lie to
// the host about a command — forge an exit status, suppress output — and
// nothing else, because every request the host answers is either
// policy-checked (dial-out) or incapable of widening anything. Containment
// is the guarantee here; the integrity of a *result* is not, which matters
// because the caller is usually an agent about to act on one.
package linuxns

import "runanywhere/internal/sandbox"

// InitArg is the argv[1] RunAnywhere re-execs itself with to become a
// sandbox's init (RunInit). cmd/runanywhere dispatches it before anything
// else; it is not a user-facing subcommand.
const InitArg = "sandbox-init"

// New returns the Linux backend on linux and an explanatory stub on other
// platforms.
func New() sandbox.Backend { return newPlatformBackend() }
