# internal/sandbox/sandboxtest — the in-memory fake backend

An in-memory `sandbox.Backend` for testing anything above the sandbox
seam (chiefly the session daemon) without a real isolation layer —
no VM, no entitlements, runs in plain `go test` everywhere including CI.

## Surface

`New()` returns a `*Backend` that records every call so tests can assert
on the exact sequence of sandbox operations performed:

- `Created []sandbox.Spec` — every spec passed to `Create`, letting
  tests verify env injection, data mounts, and network policy exactly as
  a real backend would receive them.
- `Execs []sandbox.Command` — every command executed, in order, with its
  `Phase` — this is how "provisioning never widens the session policy" is
  asserted: toolchain and boot-install steps must be `PhaseProvision`,
  and every later user command `PhaseRun`. Pair it with `Created[i].Network`
  and `EgressFor(phase)` to assert the allowlist each phase actually runs
  under, without a VM.
- `CloseCount()`, `PauseCount()`, `ResumeCount()` — teardown and
  suspend/restart counts. Methods rather than fields because the daemon
  closes its instance from its own goroutine, after the client that asked
  for the stop has already been answered.
- `Reattached []bool` — whether `Created[i]` found durable state already
  in its `StateDir`. The fake models persistence for real, in miniature:
  a spec with a `StateDir` gets a `fake-disk` marker written into it on
  first create, which later creates detect and `Close` leaves behind —
  so "a stopped environment keeps its disk and a resume re-attaches to
  it" is assertable without a VM.
- `ExecResults map[string]int` — maps a command's shell string to the
  exit code the fake should return; unlisted commands exit 0. Used to
  simulate failing install/run steps.
- `BreakTransport()` / `TransportDown()` — models the backend losing its
  channel to the guest while the guest itself is fine, which is what a
  pause can cost a real backend (see `docs/sandbox-vz.md`). Every `Exec`
  fails until `Resume` rebuilds it — the fake's `Resume` clears the flag,
  because that is what `sandbox.Instance.Resume` requires: nothing above
  the seam re-creates an instance, so a resume that left the transport
  dead would report a ready session no command can reach.
- `ExecFunc func(sandbox.Command) (int, error)` — decides a command's
  outcome instead of `ExecResults`, and may write to its `Stdout`/`Stderr`.
  This is how a test stands in for guest behaviour a fake has none of: the
  session tests use it to model a guest that actually holds a managed
  process up and answers the liveness probe, so the daemon's real launch,
  probe, stop and log scripts are exercised rather than reimplemented.

`Execs` and `Created` are appended under a mutex, because the session
daemon deliberately runs some commands (a managed process's liveness probe,
a log tail) alongside the one in its exec queue; `ExecList()` copies the
slice for assertions that may run while the daemon is still working.

`ForwardPort` returns `127.0.0.1:<guestPort>` so URL-rewrite logic can
be tested end to end.

## Role

This fake is why everything above the backend seam — the session
daemon's policy, provisioning, package installs, file ops, lifecycle —
stays fully unit-tested while only the vz backend needs the
codesigned-binary `selftest` path.
