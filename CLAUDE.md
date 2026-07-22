# RunAnywhere

## What this project is

An open source tool that empowers AI agents to run code locally on the user's machine, safely. An agent (Claude Code, Codex, any MCP client) gets an ephemeral VM sandbox with deny-by-default network egress and no host filesystem access beyond what a human approved: `execute_code` for zero-grant snippets, persistent sessions for build/test/debug loops, and the full `run` flow — point it at a GitHub URL or a local dir and it builds and serves the app, no toolchain knowledge required. The same binary works for a human at a terminal.

**One-line pitch:** "the sandbox your agent runs code in — locally, on your machine, with nothing else on it touched."

**Motivation:** AI assistants made it trivial to produce code and no easier to trust it. There is now far more code worth running than there is code worth trusting, and no local tool closes that gap without asking the user to install a container stack first.

**Hard constraint that shapes everything:** the user installs NOTHING except RunAnywhere itself. No Docker, no WSL2 pre-install, no runtimes. RunAnywhere must bundle or bootstrap its own isolation layer on every platform. This is the one thing nothing else in the space does, so it is non-negotiable — and it is hardest to honour on Windows, which is exactly where the risk sits.

### Two users, in priority order

1. **The primary user — an AI coding agent executing code on its operator's machine.** "Clone this repo and run it", "write a script and run it", "does this project's test suite pass" — today all of that happens unsandboxed, on a laptop, with real credentials in the environment. There is no good local answer: the funded competition (E2B, Daytona, Modal, Cloudflare Dynamic Workers) is cloud-first and billed per second. Local-first + zero-install + declarative egress + keychain-scoped secrets is unoccupied ground. This is who the agent-execution surface (zero-grant `execute_code`, persistent sessions, the MCP server, digest-checked approval) exists for, and this user also solves our distribution problem — their agent installs RunAnywhere because its operator said so, instead of a stranger being asked to trust an unfamiliar binary.

2. **The demo — a non-technical person handed a GitHub URL by a friend who vibe-coded something.** Real, and still the v1 acceptance test (see the reference app below), but secondary. For a plain web app, "deploy it and send a link" makes the recipient install *nothing at all*, and one-command deploys to Cloudflare/Vercel keep getting cheaper. We only clearly win where hosting is wrong: the user spends their own API key, the data is private and local, the app touches local files or hardware, it must work offline, or the author refuses an ongoing hosting bill and the liability attached to it.

**What this means for design decisions:** the pre-flight approval screen and the deny-by-default egress policy are the product, not safety hygiene bolted onto a convenience tool. Convenience is the axis where a hosted link beats us; containment and legibility are the axis where nothing else competes. When a feature trades a legible security story for a smoother install, the security story wins.

It also means the keyless `generate` design (below) is the shape of the product rather than a concession to not having an API budget: the agent is the primary user, so handing it the drafting work and validating what it writes through the same parser and planner as `run` is correct on the merits. Build-failure recovery follows the same pattern and is descoped as an in-process feature: the assistant driving RunAnywhere debugs failed builds itself through persistent sandbox sessions (`runanywhere sandbox exec` retry loops) — there is no LLM recovery agent inside RunAnywhere.

## The v1 manifest (`runanywhere.md`)

Structured sections in a markdown file — prose-friendly for authors, deterministic to execute. Exactly these concepts in v1:

- **runtime** — language/version and package manager (e.g. `python 3.12, managed with uv`)
- **install** — the dependency install command (e.g. `uv sync`)
- **secrets** — named env vars the app needs (required/optional, description, where to obtain). RunAnywhere prompts the user, stores values in the OS keychain per-app, injects as env vars into the sandbox only. Never written into the repo dir, never shared across apps.
- **network** — runtime egress allowlist (e.g. `api.anthropic.com`). Package registries are allowed during install; runtime default is deny.
- **data** — repo-relative paths that must persist across restarts (e.g. `jobs/`), mapped to a per-app host folder; "open output folder" is a UI affordance. App deletion removes the sandbox AND its data cleanly.
- **run / open** — the serve command and the URL to open (v1 targets web apps: build, serve, forward port, open browser tab).

**Parked for v2** (design the format so these add without breaking v1 files): `services` (compose-style sidecars, e.g. a vector DB — will run inside the guest via bundled nerdctl/podman, invisible to the user) and expensive-step annotations (e.g. "first use downloads a ~2GB model") for honest warnings/progress.

### Reference example (the canonical v1 test app)

A real FastAPI app (financial due-diligence report generator) is the v1 acceptance test. Its manifest:

```markdown
# Financial Due Diligence Assistant

Turns a folder of client documents into a populated PowerPoint
due-diligence report. Upload .xlsx/.pdf/.docx in the browser.

## Requirements
- runtime: python 3.12, managed with uv
- install: uv sync
- secrets:
  - ANTHROPIC_API_KEY (required) — get one at console.anthropic.com;
    used for the extraction agents
- network: api.anthropic.com    # plus package registries during install
- data: jobs/                   # user uploads and generated reports

## Run
uv run uvicorn app.server:app --port 8000
open: http://localhost:8000
```

v1 is done when a non-technical user can paste that repo's URL and end up with the app open in their browser, having typed nothing but their API key.

## Security posture

This is the headline feature, not a footnote — see "Two users" above. A user
who wanted convenience alone has cheaper options; the reason to reach for
RunAnywhere is that it will run code you have not read.

- Untrusted code + LLM-assembled build steps = treat every `runanywhere.md`, and every repo doc that feeds a drafting prompt, as a potential prompt-injection vector against the external assistant driving RunAnywhere.
- Strict, legible sandbox policy: no host filesystem access except the declared data folder; install-time network limited to package registries; runtime network deny-by-default except the manifest allowlist.
- **Pre-flight approval screen** before anything runs — a human-readable summary ("This app wants: Python 3.12, your ANTHROPIC_API_KEY, network access to api.anthropic.com, a data folder") with a single approve step. This is the primary defense against malicious manifests and doubles as cost transparency (the user's own API key gets spent).
- Secrets live in the OS keychain, injected as env vars at launch, scoped per-app.

## MVP scope (v1)

- Platforms: macOS + Linux first; Windows after.
- Web apps only — build, serve, open browser tab.
- Deterministic manifest path; rely on the user's LLM to generate the manifest file for manifest-less repos.
- Strict sandbox + pre-flight approval.
- Usable end-to-end by an agent, not only a human at a TTY: every command has to be drivable non-interactively, fail with an error an agent can act on, and never require a decision the agent cannot make on the operator's behalf. Approval is the deliberate exception — it stays human.
- Dependency/layer caching across runs; prebuilt guest base images for common stacks (Python/uv, Node, static). Honest progress UX ("Installing Python… step 2 of 5") — silent multi-minute builds feel broken.

## Build order and current status (updated 2026-07-22)

Steps 1–3 and 5 are **done**; the project is a working end-to-end tool on
macOS for manifest-bearing repos. The per-package docs in `docs/` are the
detailed source of truth — keep them current alongside this summary (the
README deliberately carries no status section).

1. ✅ Sandbox backend interface + macOS backend — `internal/sandbox` (backend
   seam + in-memory fake) and `internal/sandbox/vz`: a real Linux VM on Apple
   Virtualization.framework (Ubuntu cloud image, APFS-cloned disks,
   cloud-init, virtio-fs mounts, exec + port forwarding over SSH), plus
   deny-by-default nftables egress enforcement in the run phase.
   `runanywhere selftest` is the backend's e2e acceptance test and passes.
2. ✅ Manifest parser + deterministic executor — `internal/manifest`,
   `internal/plan`, `internal/orchestrator`, validated against the reference
   app (`internal/manifest/testdata/reference.md`).
3. ✅ Secrets (macOS keychain + injection), data-folder mapping, port
   forwarding, pre-flight approval screen (`internal/secrets`,
   `internal/preflight`), GitHub fetch without git (`internal/fetch`), and
   the CLI (`run`, `plan`, `sandbox`, `mcp`, `validate`, `generate`,
   `selftest`, `version`). Since extended with the agent surface
   (2026-07-21): agent-first approval (`plan [--json]` emits the
   pre-flight facts + a plan digest; `run --approved=<digest>` refuses on
   drift), persistent sandbox sessions (`internal/session`, `runanywhere
   sandbox preflight/start/exec/logs/list/stop`), the MCP server
   (`internal/mcpserver`, `runanywhere mcp`), and the
   `run-untrusted-repo` Claude Code skill
   (`.claude/skills/run-untrusted-repo/SKILL.md`). Extended again
   (2026-07-22) with the agent-execution surface: repo-optional sessions (no repo
   dir → private scratch workspace at /app, removed with the session),
   zero-grant sessions (a spec granting nothing — no dir, network,
   registries, secrets, or ports — starts without the digest ceremony;
   anything above keeps it), runtime-as-spec (`Spec.Runtime` /
   `--runtime`, backed by the new shared `internal/toolchain` package
   that `plan.Build` now also consumes; provisioning runs fixed
   RunAnywhere-authored commands at boot with install-phase egress),
   workspace-scoped file transfer over the daemon protocol
   (write/read/list, symlink-escape safe, 8 MB cap), a `--max-age`
   lifetime cap, and the `execute_code` MCP tool (the code-interpreter
   shape: reused zero-grant session, no approval round-trip). Still
   open on the agent surface: prebuilt per-stack base images, memory/disk
   caps, save/restore, real signing/notarization.
4. ⬜ The Linux backend (fastest to iterate on; CI-friendly) — and its secret
   store (`internal/secrets` currently has a darwin keychain impl + stub).
   Worth more than its position suggests: the wedge user's agent is often
   running on Linux or in CI, so this is the platform that serves the
   primary user, not just the easy one.
5. ✅ Manifest generation from repo inspection is **done** and keyless
   (`internal/genmanifest` + the `generate` CLI command, 2026-07-20; the
   in-process Claude API path — `Completer`/`Generate`/`claude.go` and the
   `anthropic-sdk-go` dependency — was removed 2026-07-21, leaving the
   keyless path as the only one). README/CLAUDE.md + dependency files
   become a drafting prompt from a shared format spec: `genmanifest.Prompt`
   emits the spec + repo context for an external AI assistant (Claude Code,
   Codex, a local model) already driving RunAnywhere to complete, with no
   LLM call or API key from us. It points the agent at the resolved repo
   dir for both the write and the follow-up `run` (never the URL —
   `fetch.Download` wipes the cache dir on re-fetch). The agent-written
   draft is validated through the same parser/planner as `run`. `run` on a
   manifest-less repo auto-emits the same drafting prompt itself (so an
   assistant driving `run` can write the manifest inline and re-run),
   falling back to a plain error when the repo has no docs to infer from.
   Build-failure recovery is descoped as an in-process feature
   (2026-07-22): the external assistant debugs failed builds itself via
   sandbox sessions (`internal/session`), so no LLM recovery agent will
   be built into RunAnywhere.
6. ⬜ Windows backend; then v2 features (services, expensive-step
   annotations, Wasm tier exploration).

Known gaps within the done steps: install-phase egress is still unrestricted
(registry allowlist not yet enforced), and firewall IPs are pinned at apply
time (CDN rotation mid-run gets blocked). See the README for debugging notes
on the vz backend.

### Positioning risks to keep in view

Not blockers, but they should inform what gets built next. Revisit when a
step completes.

- **Windows carries the whole thesis.** "Installs nothing" is the claim
  nothing else can match, and Windows is where the non-technical population
  actually is — yet Hyper-V is absent on Home edition and WSL2 costs a
  reboot. If the constraint cannot be honoured there, the pitch narrows to
  developers on Unix. Worth a throwaway spike well before step 6 rather
  than discovering it at step 6.
- **The long tail of builds is what kills tools in this genre.** Vagrant
  did exactly "clone a repo, run one command, get the app running," was
  everywhere for four years, and died to the maintenance cost of arbitrary
  environments. The deterministic manifest plus LLM-driven recovery is the
  right mitigation. Recovery lives with the external assistant (debugging
  failed builds through sandbox sessions), not an in-process agent — that
  keeps RunAnywhere keyless, but it means the long-tail story is only as
  good as the session tooling the assistant gets, and it still decides
  whether this works on repo #500 or only on the reference app.
- **The isolation primitive is commoditising underneath us.** Apple's
  `container` reached 1.0 in June 2026 doing VM-per-workload on
  Virtualization.framework, and microsandbox does local microVMs via
  libkrun. Neither is a competitor (both want OCI images and target
  developers), but `internal/sandbox/vz` should stay behind the
  `sandbox.Backend` seam precisely so it can be swapped if maintaining our
  own boot path stops paying for itself.

## Codebase guide

### The flow of `runanywhere run <url|dir>`

`cmd/runanywhere/main.go` wires it together, in this order:

1. `internal/fetch` — resolves a GitHub URL to a local dir via tarball
   download + extraction (deliberately no git dependency); local dirs are
   used in place.
2. `internal/manifest` — `Load`/`Validate` parses `runanywhere.md`
   (`manifest.Filename`) into the `Manifest` struct. Manifest-less repos
   error cleanly, pointing the user at `runanywhere generate` —
   `internal/genmanifest` drafts a manifest from README/CLAUDE.md +
   dependency files. `generate` is keyless: `genmanifest.Prompt` emits the
   drafting prompt (format spec + repo context) for an external AI
   assistant to complete; RunAnywhere makes no API call. The agent-written
   draft validates through the same parser/planner before the manifest is
   used. `run` itself auto-emits the same prompt when the repo has no
   manifest, so the assistant driving it can draft one inline and re-run.
3. `internal/plan` — `plan.Build` turns a validated manifest into a `Plan`:
   toolchain bootstrap steps + env (via `internal/toolchain`, the shared
   runtime-request mapping sessions also consume as `Spec.Runtime`; only
   `uv` maps from manifests so far), install steps, run commands, network
   policy, and the port parsed from the open URL. Deterministic; no LLM
   on this path.
4. `internal/preflight` — `Render(plan)` is the approval screen; the user
   confirms before anything executes.
5. `internal/secrets` — per-app keychain lookup, hidden-input prompt for
   anything missing, values saved back to the keychain. `keychain_darwin.go`
   shells out to `/usr/bin/security` with the value on stdin (never argv);
   `store_other.go` is the not-yet-implemented stub for other platforms.
6. `internal/sandbox` — `ForHost()` (select.go) returns the backend
   registered for this GOOS; `main.go`'s `init` registers `vz.New` for
   darwin. The seam is `Backend`/`Instance`/`Spec`/`Command` in sandbox.go —
   the orchestrator never touches a hypervisor directly.
7. `internal/orchestrator` — `Run(ctx, plan, opts)` executes against any
   backend: creates the instance, runs toolchain + install steps with
   `AllowRegistries: true`, runs all-but-the-last run command as setup, then
   forwards the port and leaves the last run command in the foreground as
   the server under the manifest's egress allowlist. `WaitReady` polls TCP
   on the forwarded port; `Close` tears down (data mounts survive).

Approval has two forms, same facts: the interactive TTY prompt, or the
agent path — `runanywhere plan [--json]` emits the summary + a plan
digest (`plan.Digest`, sha256 over repo dir + canonical plan JSON), a
human approves in the agent's conversation, and `run --approved=<digest>
<resolved-dir>` recomputes and refuses on drift. `confirm` hard-fails on
non-TTY stdin; there is no approval-skipping flag.

Alongside the `run` flow, two packages serve agents directly (see
docs/session.md, docs/mcpserver.md):
`internal/session` (persistent sandbox sessions — `runanywhere sandbox
preflight/start/exec/logs/list/stop`, a detached daemon per session
holding the VM behind a unix-socket JSON protocol, policy fixed at
digest-checked approval and never widened by an exec; repo dir optional
— absent, a scratch workspace is mounted at /app — and zero-grant specs
start approval-free; the protocol also carries workspace-scoped file
transfer) and `internal/mcpserver` (`runanywhere mcp`, the session
surface as MCP tools over stdio, digest enforced server-side for
anything above zero-grant, plus `execute_code` — run a snippet in a
reused zero-grant session, the code-interpreter shape).

### The macOS backend (`internal/sandbox/vz`)

Boot sequence is documented in vz.go's package comment: Ubuntu cloud image
downloaded once and converted qcow2→raw in pure Go (image.go), per-instance
APFS copy-on-write clones (clonefile_darwin.go), cloud-init NoCloud seed ISO
for user + virtio-fs mounts (cloudinit.go), guest IP discovered from the
macOS DHCP lease table by MAC (leases.go), exec and port forwarding over SSH
(sshutil.go). firewall.go generates the deny-by-default nftables script the
backend applies inside the guest when execution transitions from install to
run. Files are split with `//go:build darwin` plus stubs (vz_stub.go,
clonefile_other.go) so the package compiles on every platform.

### Invariants to preserve when changing things

- `sandbox.Spec` is derived entirely from the manifest plus user-approved
  values; backends must never widen it.
- `AllowRegistries` is set only on toolchain/install commands, never on run
  commands — the orchestrator owns that decision.
- Secret values exist only in memory and as sandbox env vars: never on
  disk, never in argv, never in the repo dir.
- Toolchain state (venvs, caches) goes on the guest's own disk via
  `Plan.ToolchainEnv` (e.g. `UV_PROJECT_ENVIRONMENT`), not the shared /app
  mount — heavy small-file IO over Apple's virtio-fs is slow and flaky.
- The repo is always mounted at `/app` in the guest
  (`orchestrator.GuestAppDir`); data dirs are mounted over it.

Per-package docs live in `docs/` (one markdown file per internal
package, plus an index); keep them current when a package's surface or
invariants change.

### Building, testing, verifying

- `go test ./...` and `go vet ./...` run everywhere with no entitlement —
  unit tests use `internal/sandbox/sandboxtest` (in-memory fake backend)
  and pure-logic tests in each package. All green as of 2026-07-20.
- Anything touching the real VM path needs `./scripts/build.sh` (go build +
  codesign with `build/vz.entitlements`), then `./runanywhere selftest` —
  the backend's e2e acceptance test: boot, exec, repo mount, and all three
  egress-policy cases. First run downloads a ~600 MB base image (cached).
- `./runanywhere validate <dir>` checks a manifest and previews the
  approval screen without booting anything.
- Debugging the VM: `RUNANYWHERE_DEBUG_KEEP=1` keeps instance state dirs;
  hidden `runanywhere debugvm <dir>` gives an interactive exec loop
  (details in the README's Development section).
- Releases: pushing a `v*` tag runs `.github/workflows/release.yml` —
  vet/test, then prebuilt binaries for darwin arm64/amd64 (cgo, codesigned
  with the vz entitlement on a macOS runner) and static linux amd64/arm64,
  tarballs + SHA256SUMS published as a GitHub release. `main.version` is a
  `var` stamped via `-ldflags`. macOS signing is ad-hoc until the Developer
  ID / notarization repo secrets documented in the workflow header are set;
  until then browser-downloaded binaries hit Gatekeeper quarantine (curl
  installs are unaffected — the README Install section covers this).

## Working conventions

- Never introduce a runtime dependency (Python, Node, etc.) in the orchestrator itself — single static Go binary, always.
- Prefer boring, auditable dependencies; this tool asks users to trust it with code execution.
- Judge every feature against both users: an agent driving the CLI on an operator's behalf, and someone who cannot set up a dev environment. A feature that serves neither is out of scope; when they conflict, the agent path wins on ergonomics and the human path wins on anything involving approval.
- Build with `scripts/build.sh`, not bare `go build` — the binary must be codesigned with the virtualization entitlement (`build/vz.entitlements`) or the vz backend won't start.
- A Stop hook (`.claude/hooks/remind-claude-md.sh`) blocks the end of a Claude session once when source files are newer than CLAUDE.md. Update the stale sections (this status list, the `docs/` package docs); if nothing is stale, `command touch CLAUDE.md` to clear the check (always use the `command` prefix: this machine's zsh profile defines a `touch` function that SSHes to a remote host).