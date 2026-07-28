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
- `Closed int` — teardown count.
- `ExecResults map[string]int` — maps a command's shell string to the
  exit code the fake should return; unlisted commands exit 0. Used to
  simulate failing install/run steps.

`ForwardPort` returns `127.0.0.1:<guestPort>` so URL-rewrite logic can
be tested end to end.

## Role

This fake is why everything above the backend seam — the session
daemon's policy, provisioning, package installs, file ops, lifecycle —
stays fully unit-tested while only the vz backend needs the
codesigned-binary `selftest` path.
