# internal/sandbox — the isolation-backend interface

This package defines the seam that each platform's isolation layer
implements: a macOS VM and a rootless Linux container today, Windows
next, possibly a Wasm tier later. The session layer never speaks to a
hypervisor directly. The seam is narrow, and that is what lets a new
backend go in without a rewrite.

The two backends use fully different primitives — a VM with a firewall in
the guest, and namespaces with a proxy on the host. That is the real test
of the seam. The layers above it do not change with the backend.

## The interface

- `Backend` — `Name()`, `Available(ctx)` (gives a clear error when the
  host cannot run it), `Create(ctx, Spec) (Instance, error)`.
- `Instance` — one sandbox that runs and holds one app:
  - `Exec(ctx, Command) (exitCode, error)` — runs a shell command in the
    app work directory. Output streams to the writers of the command.
  - `ForwardPort(ctx, guestPort) (hostAddr, error)`.
  - `Pause(ctx)` / `Resume(ctx)` — stops and restarts the sandbox
    without teardown. The caller must not have a command in flight. A
    resume of a sandbox that runs is a no-op, so a caller that lost the
    state can always call it.
  - `Close(ctx)` — teardown. Mounted data directories are on the host
    and stay. A `StateDir` stays if the spec named one. The backend
    discards everything else.

## Spec — what an app gets

`Spec` comes fully from the session spec that the human approved.
**Backends must never make it wider.** The fields:

- `AppName`.
- `RepoDir` — mounted as the working directory.
- `DataMounts` — the only other host paths with write access.
- `Env` — injected at exec time. It includes secrets. The backend passes
  it as given and never writes it to disk.
- `ExpandEnv` — like `Env`, but the guest shell expands it. Never
  secrets.
- `StateDir`.
- `Network`.

`StateDir` is how persistence reaches a backend: a directory, owned by
the caller, that holds the durable state of the instance. When it is not
empty, `Create` attaches to the instance that is already there, and does
not build a new one; `Close` keeps the directory. When it is empty, the
instance is ephemeral. It is a **location, not a grant**: it says where
the instance lives, never what the instance may touch. Backends must read
no policy out of it. The session layer sets it only for an approved
`Persist` session, and points it at `<session dir>/vm`.

## NetworkPolicy and Phase — who may reach what, and when

`NetworkPolicy` is deny-by-default egress, and it is complete on its own.
With its fields and the `Phase` of a `Command`, a backend has everything
that it needs to select the correct allowlist, and no reason to add a
host of its own. That is what makes "backends never make the spec wider"
a mechanical fact, not an agreement.

- `AllowHosts` — the approved run-time allowlist, already canonical (see
  [egress](egress.md)). It can contain single-label wildcards. The vz
  backend refuses those; it does not ignore them without a message. The
  linuxns backend matches names for each connection and can enforce them.
- `AllowRegistries` — the human approved package-registry egress for the
  full session, so `RegistryHosts` apply to user commands too.
- `RegistryHosts` — the *expansion* of that grant (pypi.org and
  files.pythonhosted.org for pip, and so on). The session layer computes
  it, so a backend never has to guess which registry a runtime uses.
- `ProvisionHosts` — the hosts that RunAnywhere's own toolchain setup
  reaches (apt mirrors, the uv installer). Provision phase only, never
  user code.

`Command.Phase` is **not** a grant. It selects between sets that the
approved policy already contains. `PhaseProvision` is a setup or install
step that RunAnywhere wrote. `PhaseRun` is agent code. The session daemon
sets it: provision for toolchain steps and boot-time installs, run for
everything that an agent asks for. Mid-session installs are run-phase: a
registries-approved session already has the registry hosts in its
run-phase allowlist, so they need no extra reach.

`NetworkPolicy.EgressFor(phase) (egress.Policy, error)` is the single
place where that map lives. **Build rules from it, not from the fields.**
Then a backend cannot disagree with the approval screen. It fails, and
does not fall back to a wide policy: nothing may run under a policy that
does not parse.

| Phase | Allowlist |
| --- | --- |
| `PhaseProvision` | `AllowHosts` + `ProvisionHosts` + `RegistryHosts` |
| `PhaseRun` | `AllowHosts`, plus `RegistryHosts` only if `AllowRegistries` |

When the instance gets to `PhaseRun`, the policy locks for the remainder
of the instance's life. **Known gap, vz only:** that backend applies its
ruleset only on the first `PhaseRun` command. Thus it computes
`EgressFor(PhaseProvision)` but does not enforce it: provisioning and
boot-time installs run there with no egress limit. The linuxns backend
enforces both phases from boot, because its enforcement point is a proxy
on the host, not a ruleset in the guest that must first go in. See the
known-gaps list in `CLAUDE.md`.

## Backend selection (select.go)

Platform packages register one constructor for each GOOS with
`Register(goos, ctor)`. The `init` in `cmd/runanywhere` connects them (vz
for darwin, linuxns for linux). `ForHost()` selects the backend for the
current platform, and gives a clear error on platforms with no support.

A backend can need the binary to route an argument of its own:
`linuxns.InitArg`, which is how that backend runs itself again as the
init of a sandbox. A program that includes these backends must dispatch
that argument before its own argument parsing. A program that does not
gets a child that runs *itself* inside the new namespaces, instead of the
init.

## Testing

`sandbox/sandboxtest` supplies the fake backend in memory (see
[sandbox-sandboxtest.md](sandbox-sandboxtest.md)). All the layers above
the seam are unit-testable with it. No entitlements and no VMs are
necessary.
