# Integration tests — the options

This document gives the options for scenario-level integration tests:
tests that boot a real sandbox, start a real process, and make an HTTP
request through a real forwarded port. Target scenarios, from the
request that caused this document:

1. Create a sandbox together with a managed process.
2. Update the process, then restart it.
3. Make sure the process is still reachable through the forwarded port.

## What already exists

- `go test ./...` — unit tests against the fake backend
  (`internal/sandbox/sandboxtest`) and pure-logic tests. No VM, no
  entitlement, runs everywhere.
- `runanywhere selftest` — the backend acceptance test. It boots real
  VMs (vz) or real namespace sandboxes (linuxns) and checks exec, the
  repo mount, the three egress cases, persistence, and pause/resume.
  It is Go code inside the binary, and it is deliberately not a
  scenario language.

The gap between these two is the scenario test: a human-readable
description of a user journey, run against a real backend and the real
HTTP or CLI surface.

## Requirements that all options share

- A real backend. On macOS: a binary from `./scripts/build.sh` (the vz
  entitlement). On Linux: unprivileged user namespaces and overlayfs
  (see `docs/sandbox-linuxns.md`; `runanywhere selftest` tells you
  quickly whether the machine qualifies).
- Minutes, not milliseconds. The first boot downloads a base image.
  Keep these tests out of the default `go test` path and run them as a
  separate CI job or a manual step.
- An isolated session root. Set `RUNANYWHERE_SESSION_ROOT` to a
  temporary directory, so the tests never touch the operator's real
  sandboxes.

## Option A — Behave (Python BDD)

[Behave](https://behave.readthedocs.io/) runs Gherkin feature files
with Python step implementations. A scaffold is included at
`tests/integration/behave/` and covers the three target scenarios by
driving the UI HTTP API (create, restart, destroy, reachability) plus
the CLI for the one verb the UI does not expose (`sandbox process
edit`).

- Good: the scenarios read as plain sentences. Non-Go contributors can
  read and extend them. Behave is a mature tool with good reports.
- Good: the steps drive the real surfaces (the UI server's routes and
  the CLI), which is exactly what the target scenarios describe.
- Cost: a second toolchain. RunAnywhere itself must never gain a
  runtime dependency; a Python test harness does not break that rule
  (nothing ships), but CI and contributors now need Python and
  `pip install behave`. The steps use only the Python standard library
  on top of Behave, to keep that cost at one package.

Run it:

    cd tests/integration/behave
    pip install behave
    behave

See `tests/integration/behave/README.md` for the environment variables
and the cleanup story.

## Option B — godog (Cucumber for Go)

[godog](https://github.com/cucumber/godog) runs the same Gherkin
feature files with step implementations in Go, under `go test`.

- Good: the same readable scenarios, one toolchain. The steps can call
  `internal/session` directly or drive the HTTP API, and they can reuse
  the repository's test helpers.
- Good: one `go test -tags integration ./tests/integration/...` command
  in CI; no Python.
- Cost: one Go module dependency (the project prefers boring, auditable
  dependencies — godog is a test-only dependency, which is the mild
  form of that cost). Step code in Go is more verbose than in Python.

Sketch (not included in the repository yet):

    //go:build integration

    func InitializeScenario(ctx *godog.ScenarioContext) {
        ctx.Step(`^a sandbox "([^"]*)" with forwarded port (\d+)$`, createSandbox)
        ctx.Step(`^the forwarded port answers HTTP$`, portAnswers)
        // ...
    }

The Behave scaffold's feature file works for godog unchanged — Gherkin
is the shared language, so a later move from A to B keeps the
scenarios.

## Option C — a plain Go scenario harness

A `tests/integration` package behind a build tag, written as ordinary
Go tests: `TestCreateSandboxWithProcess`, `TestProcessEditRestart`,
each calling the HTTP API or `internal/session` and asserting with the
standard library.

- Good: zero new dependencies of any kind. The tests live next to the
  code, use the same helpers, and fail with Go stack traces.
- Good: the least machinery — `selftest` already shows the shape.
- Cost: no shared scenario language. A product person cannot read
  `TestProcessEditRestart` the way they read a feature file, and each
  new scenario is Go code.

## Recommendation

- Choose **godog (B)** or **plain Go (C)** for the suite that CI runs:
  one toolchain, and the linuxns backend already gives CI a real
  backend on an ordinary Linux runner (when the runner permits
  unprivileged user namespaces).
- Use the **Behave scaffold (A)** as the executable specification when
  Gherkin readability matters to the team, or when the people who write
  scenarios work in Python. It is complete for the three target
  scenarios and is the fastest path to a first green run on a developer
  machine.
- Whichever option runs in CI: keep it a separate job from `go test
  ./...`, give it a real timeout (a first boot downloads a base
  image), and point `RUNANYWHERE_SESSION_ROOT` at a per-run temporary
  directory so a failed run cannot leak state into the next one.

## What the scenarios exercise, precisely

| Step in the scenario | Surface | Route or command |
|---|---|---|
| preview the draft policy | UI API | `POST /api/new/preview` |
| create the sandbox + first process | UI API | `POST /api/new/create` (digest echoed, recomputed server-side) |
| check the recorded process | UI API | `GET /api/sessions/{name}` |
| find the live host port | UI API | `GET /api/sessions/{name}` → `state.forwards` |
| reach the process | plain HTTP | `GET http://127.0.0.1:<host-port>/` |
| update the process | CLI | `runanywhere sandbox process edit <session> <proc> -- <command…>` |
| apply the update | UI API | `POST /api/sessions/{name}/processes/{proc}/restart` |
| destroy | UI API | `POST /api/sessions/{name}/destroy` (typed name + digest) |

The table doubles as the coverage statement: these are the same routes
and commands an operator (or an agent) uses, with no test-only path
into the product.
