# internal/sandbox — the isolation-backend interface

Defines the seam every platform's isolation layer implements: a macOS VM
and a rootless Linux container today, Windows next, a Wasm tier someday.
The session layer never talks to a hypervisor directly — keeping this seam
narrow is what lets backends slot in without a rewrite.

The two shipped backends are built from completely different primitives —
a VM with an in-guest firewall, and namespaces with a host-side proxy —
which is the seam's real test. Everything above it is unchanged by which
one is running.

## The interface

- `Backend` — `Name()`, `Available(ctx)` (descriptive error when the
  host can't run it), `Create(ctx, Spec) (Instance, error)`.
- `Instance` — one running sandbox holding one app:
  - `Exec(ctx, Command) (exitCode, error)` — run a shell command at the
    app workdir, output streamed to the command's writers;
  - `ForwardPort(ctx, guestPort) (hostAddr, error)`;
  - `Pause(ctx)` / `Resume(ctx)` — suspend and restart the sandbox
    without tearing it down. Callers must not have a command in flight;
    resuming a running sandbox is a no-op, so a caller that lost track of
    the state can always call it.
  - `Close(ctx)` — tear down; mounted data dirs live on the host and
    survive, so does a `StateDir` if the spec named one, and everything
    else is discarded.

## Spec — what an app gets

`Spec` is derived entirely from the human-approved session spec;
**backends must never widen it**. Fields: `AppName`, `RepoDir` (mounted
as the working directory), `DataMounts` (the only other writable host
paths), `Env` (injected at exec time, includes secrets, passed literally,
never written to disk by the backend), `ExpandEnv` (like Env but
shell-expanded in the guest — never secrets), `StateDir`, and `Network`.

`StateDir` is how persistence reaches a backend: a caller-owned directory
where the instance's durable state lives. Non-empty means `Create`
re-attaches to whatever instance is already there instead of building a
fresh one, and `Close` leaves the directory behind; empty is the
ephemeral default. It is a **location, not a grant** — it says where the
instance lives, never what it may touch, and backends must read no policy
out of it. The session layer sets it only for an approved `Persist`
session, and points it at `<session dir>/vm`.

## NetworkPolicy and Phase — who may reach what, and when

`NetworkPolicy` is deny-by-default egress, and it is deliberately
self-sufficient: between its fields and a `Command`'s `Phase`, a backend
has everything it needs to pick the right allowlist and no reason to
invent a host of its own. That is what makes "backends never widen the
spec" mechanical rather than a convention.

- `AllowHosts` — the approved runtime allowlist, already canonical (see
  [egress](egress.md)). May contain single-label wildcards; the vz
  backend refuses those rather than silently ignoring them, while the
  linuxns backend matches names per connection and can enforce them.
- `AllowRegistries` — the human approved package-registry egress for the
  whole session, so `RegistryHosts` apply to user commands too.
- `RegistryHosts` — the *expansion* of that grant (pypi.org and
  files.pythonhosted.org for pip, and so on). The session layer computes
  it so a backend never has to guess which registry a runtime uses.
- `ProvisionHosts` — what RunAnywhere's own toolchain setup reaches (apt
  mirrors, the uv installer). Provision phase only, never user code.

`Command.Phase` is **not** a grant — it selects among sets the approved
policy already contains. `PhaseProvision` is a RunAnywhere-authored setup
or install step; `PhaseRun` is agent code. The session daemon assigns it:
provision for toolchain and boot-time installs, run for everything an
agent asks for, including mid-session installs (a registries-approved
session already has the registry hosts in its run-phase allowlist, so
they need no extra reach).

`NetworkPolicy.EgressFor(phase) (egress.Policy, error)` is the single
place that mapping lives — **build rules from it, not from the fields**,
so a backend cannot disagree with the approval screen. It fails rather
than falling back to something permissive: a policy that will not parse
is one nothing should run under.

| Phase | Allowlist |
| --- | --- |
| `PhaseProvision` | `AllowHosts` + `ProvisionHosts` + `RegistryHosts` |
| `PhaseRun` | `AllowHosts`, plus `RegistryHosts` only if `AllowRegistries` |

Reaching `PhaseRun` locks the policy down for the rest of the instance's
life. **Known gap, vz only:** that backend applies its ruleset only on the
first `PhaseRun` command, so `EgressFor(PhaseProvision)` is computed and not
enforced — provisioning and boot-time installs run with unrestricted egress
there. The linuxns backend enforces both phases from boot, because its
enforcement point is a host-side proxy rather than an in-guest ruleset that
has to be installed first. See the known-gaps list in `CLAUDE.md`.

## Backend selection (select.go)

Platform packages register a constructor per GOOS via
`Register(goos, ctor)` — wired in `cmd/runanywhere`'s `init` (vz for
darwin, linuxns for linux). `ForHost()` picks the backend for the current
platform and errors descriptively on unsupported ones.

A backend may need the binary to route an argument of its own —
`linuxns.InitArg`, which is how it re-execs itself as a sandbox's init.
Any program embedding these backends has to dispatch that before its own
argument parsing; a program that does not gets a child that runs *itself*
inside the new namespaces instead of the init.

## Testing

`sandbox/sandboxtest` provides the in-memory fake (see
[sandbox-sandboxtest.md](sandbox-sandboxtest.md)); anything above the
seam is unit-testable with it, no entitlements or VMs required.
