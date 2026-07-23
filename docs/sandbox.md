# internal/sandbox — the isolation-backend interface

Defines the seam every platform's isolation layer implements: macOS VM
today, Linux rootless and Windows WSL2 next, a Wasm tier someday. The
session layer never talks to a hypervisor directly — keeping this seam
narrow is what lets backends slot in without a rewrite.

## The interface

- `Backend` — `Name()`, `Available(ctx)` (descriptive error when the
  host can't run it), `Create(ctx, Spec) (Instance, error)`.
- `Instance` — one running sandbox holding one app:
  - `Exec(ctx, Command) (exitCode, error)` — run a shell command at the
    app workdir, output streamed to the command's writers;
  - `ForwardPort(ctx, guestPort) (hostAddr, error)`;
  - `Close(ctx)` — tear down; mounted data dirs live on the host and
    survive, everything else is discarded.

## Spec — what an app gets

`Spec` is derived entirely from the human-approved session spec;
**backends must never widen it**. Fields: `AppName`, `RepoDir` (mounted
as the working directory), `DataMounts` (the only other writable host
paths), `Env` (injected at exec time, includes secrets, passed literally,
never written to disk by the backend), `ExpandEnv` (like Env but
shell-expanded in the guest — never secrets), and `Network`.

`NetworkPolicy` is deny-by-default egress: `AllowRegistries` (package
registries, install phase only) and `AllowHosts` (the approved runtime
allowlist). `Command.AllowRegistries` widens egress per command; the
session daemon sets it on toolchain-provisioning and package-install
steps, and on user commands only when the approved spec allows
registries — that decision belongs to the session layer, not backends.

## Backend selection (select.go)

Platform packages register a constructor per GOOS via
`Register(goos, ctor)` — wired in `cmd/runanywhere`'s `init` (vz for
darwin). `ForHost()` picks the backend for the current platform and
errors descriptively on unsupported ones.

## Testing

`sandbox/sandboxtest` provides the in-memory fake (see
[sandbox-sandboxtest.md](sandbox-sandboxtest.md)); anything above the
seam is unit-testable with it, no entitlements or VMs required.
