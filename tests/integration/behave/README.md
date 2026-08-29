# Behave integration tests

These tests boot a real sandbox and drive the same surfaces an operator
uses: the UI server's HTTP API and the CLI. They cover:

1. Create a sandbox together with a managed process.
2. Reach the process through the forwarded port.
3. Edit the process command, restart it, and reach it again.
4. Destroy the sandbox.

See `docs/integration-testing.md` for the option analysis (Behave vs
godog vs plain Go).

The feature file here (`features/sandbox.feature`) is shared: the godog
suite at `tests/integration/godog/` runs the same file under `go test
-tags integration`, so the two runners cannot drift apart. A change to
the feature file needs matching steps in BOTH `features/steps/` (Python)
and `tests/integration/godog/suite_test.go` (Go).

## Requirements

- A `runanywhere` binary with a working backend on this machine:
  - macOS: build with `./scripts/build.sh` (the vz entitlement).
  - Linux: unprivileged user namespaces and overlayfs must be
    available. `runanywhere selftest` verifies the machine quickly.
- Python 3.9+ and Behave: `pip install behave`.
- Network access for the first run (it downloads the guest base
  image). Later runs use the cache.

The steps use only the Python standard library on top of Behave. The
product itself gains no dependency: nothing here ships in the binary.

## Run

    cd tests/integration/behave
    pip install behave
    behave

Useful variables:

- `RUNANYWHERE_BIN` — path to the binary. Default: `runanywhere` on
  PATH, or the repository root's `./runanywhere` when present.
- `RA_IT_TIMEOUT` — seconds to wait for the create job. Default 900
  (the first boot downloads a base image).

`behave --dry-run` checks that every scenario step has an
implementation, without booting anything.

## Isolation and cleanup

`environment.py` creates a temporary session root and exports
`RUNANYWHERE_SESSION_ROOT` for the UI server, the CLI, and every
sandbox the tests create. The tests never see or touch the operator's
real sandboxes. After the run, the harness destroys the sandboxes it
created, stops the UI server, and removes the temporary root.

## How the harness talks to the UI server

`environment.py` starts `runanywhere ui`, reads the printed URL for the
port, and reads the bearer token from `<root>/.ui-token` (the harness
runs as the same uid, which is the documented boundary). Every request
carries the `X-RunAnywhere-Token` header, `Content-Type:
application/json`, and an exact `Origin` — the same CSRF gate a browser
passes.
