# internal/sandbox/sandboxtest — the fake backend in memory

This package is a `sandbox.Backend` in memory. Tests use it to examine
all the layers above the sandbox seam (primarily the session daemon)
without a real isolation layer. It needs no VM and no entitlements. It
runs in plain `go test` everywhere, including CI.

## Surface

`New()` returns a `*Backend` that records each call. Tests can then make
assertions on the exact sequence of sandbox operations:

- `Created []sandbox.Spec` — each spec that went to `Create`. Tests use
  it to make sure that environment injection, data mounts, and the
  network policy are exactly what a real backend would receive.
- `Execs []sandbox.Command` — each command, in order, with its `Phase`.
  This is how tests show that provisioning never makes the session policy
  wider: toolchain steps and boot-install steps must be `PhaseProvision`,
  and each later user command must be `PhaseRun`. Use it together with
  `Created[i].Network` and `EgressFor(phase)` to make assertions on the
  allowlist for each phase, without a VM.
- `CloseCount()`, `PauseCount()`, `ResumeCount()` — counts for teardown,
  suspend, and restart. These are methods, not fields, because the daemon
  closes its instance from its own goroutine, after it has answered the
  client that asked for the stop.
- `Reattached []bool` — tells you if `Created[i]` found durable state in
  its `StateDir`. The fake models persistence correctly, at a small
  scale: when a spec has a `StateDir`, the first create writes a
  `fake-disk` marker into it. Later creates find the marker, and `Close`
  keeps it. Thus a test can show that "a stopped environment keeps its
  disk, and a resume attaches to it again" without a VM.
- `ExecResults map[string]int` — maps the shell string of a command to
  the exit code that the fake must return. Commands that are not in the
  map exit 0. Tests use this to simulate failed install steps or run
  steps.
- `BreakTransport()` / `TransportDown()` — models a backend that loses
  its channel to the guest while the guest itself is good. A pause can
  cause this in a real backend (see `docs/sandbox-vz.md`). Each `Exec`
  fails until `Resume` makes the channel again. The fake's `Resume`
  clears the flag, because `sandbox.Instance.Resume` requires that: no
  layer above the seam makes an instance again, so a resume that keeps
  the transport dead would report a ready session that no command can
  reach.
- `ExecFunc func(sandbox.Command) (int, error)` — decides the result of
  a command instead of `ExecResults`, and can write to its `Stdout` and
  `Stderr`. A test uses this to supply guest behavior that a fake does
  not have. The session tests use it to model a guest that holds a
  managed process up and answers the liveness probe. Thus the tests run
  the daemon's real launch, probe, stop, and log scripts, and do not make
  copies of them.

The fake appends to `Execs` and `Created` under a mutex, because the
session daemon runs some commands (the liveness probe of a managed
process, a log tail) in parallel with the command in its exec queue.
`ExecList()` copies the slice, for assertions that run while the daemon
does other work.

`ForwardPort` returns `127.0.0.1:<guestPort>`, so tests can examine the
URL-rewrite logic from end to end.

## Role

This fake is the reason that all the layers above the backend seam — the
session daemon's policy, provisioning, package installs, file operations,
and lifecycle — have full unit-test coverage. Only the vz backend needs
the `selftest` path with a codesigned binary.
