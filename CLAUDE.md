# RunAnywhere

## What this project is

An open source tool that makes it trivial to run someone else's app locally. The user pastes a GitHub URL; RunAnywhere clones the repo, builds it in an ephemeral sandboxed environment on the user's own machine, and runs it — no toolchain knowledge required.

**Motivation:** AI assistants have made it easy for anyone to write an app, but sharing it is still hard. The gap between "code exists on GitHub" and "my non-technical friend can run it" is huge. RunAnywhere closes that gap.

**One-line pitch:** "npx-for-anything — paste a GitHub URL, get a running app, no setup."

**Hard constraint that shapes everything:** the end user installs NOTHING except RunAnywhere itself. No Docker, no WSL2 pre-install, no runtimes. RunAnywhere must bundle or bootstrap its own isolation layer on every platform.

## Core decisions (settled — don't relitigate without discussion)

1. **Language: Go.** Rationale: the project is a cross-platform virtualization orchestrator, and the entire relevant ecosystem is Go — vfkit and Lima (macOS Virtualization.framework), hcsshim/WSL2 plumbing (Windows), containerd/nerdctl (in-guest tooling). Go gives us these as importable libraries and same-language reference implementations; Go also produces the single static binary our distribution story requires, and has the larger infra-contributor pool.

2. **Local-first execution.** The ephemeral environment lives on the user's machine, not in the cloud. Free to run, no hosting/billing/abuse burden, strong privacy story.

3. **Embedded isolation, per platform** (consequence of the nothing-else-to-install constraint — we do NOT merely detect Docker):
   - **macOS**: lightweight Linux VM via Apple Virtualization.framework, using vfkit/Lima-style machinery bundled in the app.
   - **Windows**: WSL2 driven programmatically (scripted enablement if absent); hcsshim where needed. Ships after macOS/Linux.
   - **Linux**: rootless — user namespaces + bubblewrap or embedded runc-level machinery; a VM is not required.
   - **Future tier, not v1**: Wasm/WASI via Wasmtime — true zero-bootstrap sandbox with capability-based security; blocked today because arbitrary repos (native deps, full POSIX assumptions) can't yet run under WASI. Design the sandbox backend as a clean interface so backends are interchangeable and a Wasm tier can slot in later without a rewrite.
   - If a container runtime (Docker/Podman/OrbStack) is already present, we MAY use it as an optimization, but it is never required.

4. **Manifest-first, LLM-fallback.** Repos may include a `runanywhere.md` manifest. Design goal: most builds succeed *deterministically* from the manifest with no LLM call. The LLM agent is the fallback layer — build-failure recovery, gap-filling, repos with no manifest (infer from README + inspection). Manifest optional so the tool works on existing repos with zero adoption effort.

5. **LLM access model:** keyless when the manifest suffices; keyless too for manifest *generation* when an external AI assistant is driving RunAnywhere (`generate --print-prompt` emits the drafting instructions for it — no API call from us); BYO API key for the in-process generation/agent path; local models via Ollama supported. No hosted proxy (avoids accounts/costs for us).

## The v1 manifest (`runanywhere.md`)

Structured sections in a markdown file — prose-friendly for authors, deterministic to execute. Exactly these concepts in v1:

- **runtime** — language/version and package manager (e.g. `python 3.12, managed with uv`)
- **install** — the dependency install command (e.g. `uv sync`)
- **secrets** — named env vars the app needs (required/optional, description, where to obtain). RunAnywhere prompts the user, stores values in the OS keychain per-app, injects as env vars into the sandbox only. Never written into the repo dir, never shared across apps.
- **network** — runtime egress allowlist (e.g. `api.anthropic.com`). Package registries are allowed during install; runtime default is deny.
- **data** — repo-relative paths that must persist across restarts (e.g. `jobs/`), mapped to a per-app host folder; "open output folder" is a UI affordance. App deletion removes the sandbox AND its data cleanly.
- **run / open** — the serve command and the URL to open (v1 targets web apps: build, serve, forward port, open browser tab).

**Parked for v2** (design the format so these add without breaking v1 files): `services` (compose-style sidecars, e.g. a vector DB — will run inside the guest via bundled nerdctl/podman, invisible to the user) and expensive-step annotations (e.g. "first use downloads a ~2GB model") for honest warnings/progress.

**Adoption on-ramp:** RunAnywhere should be able to *generate* a draft manifest by reading a repo (README, lockfiles, etc.) so authors only review it. Vibe-coders never write it by hand.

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

- Untrusted code + LLM-assembled build steps = treat every `runanywhere.md` as a potential prompt-injection vector against the fallback agent.
- Strict, legible sandbox policy: no host filesystem access except the declared data folder; install-time network limited to package registries; runtime network deny-by-default except the manifest allowlist.
- **Pre-flight approval screen** before anything runs — a human-readable summary ("This app wants: Python 3.12, your ANTHROPIC_API_KEY, network access to api.anthropic.com, a data folder") with a single approve step. This is the primary defense against malicious manifests and doubles as cost transparency (the user's own API key gets spent).
- Secrets live in the OS keychain, injected as env vars at launch, scoped per-app.

## MVP scope (v1)

- Platforms: macOS + Linux first; Windows after.
- Web apps only — build, serve, open browser tab.
- Deterministic manifest path; LLM fallback for recovery and manifest-less repos.
- Strict sandbox + pre-flight approval.
- Dependency/layer caching across runs; prebuilt guest base images for common stacks (Python/uv, Node, static). Honest progress UX ("Installing Python… step 2 of 5") — silent multi-minute builds feel broken.

## Build order and current status (updated 2026-07-20)

Steps 1–3 are **done**; the project is a working end-to-end tool on macOS for
manifest-bearing repos. The README's Status section is the detailed,
per-package source of truth — keep it current alongside this summary.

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
   the CLI (`run`, `validate`, `generate`, `selftest`, `version`).
4. ⬜ The Linux backend (fastest to iterate on; CI-friendly) — and its secret
   store (`internal/secrets` currently has a darwin keychain impl + stub).
5. 🟡 Manifest generation from repo inspection is **done**
   (`internal/genmanifest` + the `generate` CLI command, 2026-07-20;
   keyless path added 2026-07-21): README/CLAUDE.md + dependency files
   become a drafting prompt via one shared spec, reached two ways.
   `generate --print-prompt` is **keyless** — `genmanifest.Prompt`
   emits the format spec + repo context for an external AI assistant
   (Claude Code, Codex, a local model) already driving RunAnywhere to
   complete, with no LLM call from us; it points the agent at the
   resolved repo dir for both the write and the follow-up `run` (never
   the URL — `fetch.Download` wipes the cache dir on re-fetch). Plain
   `generate` calls the Claude API (`anthropic-sdk-go`, BYO
   `ANTHROPIC_API_KEY`) and feeds validation errors back for up to 3
   attempts. Either way drafts are validated through the same
   parser/planner as `run`. `run` on a manifest-less repo auto-emits the
   keyless drafting prompt itself (so an assistant driving `run` can
   write the manifest inline and re-run), falling back to a plain error
   when the repo has no docs to infer from. The LLM fallback *agent*
   (build-failure recovery during `run`) is still ⬜.
6. ⬜ Windows backend; then v2 features (services, expensive-step
   annotations, Wasm tier exploration).

Known gaps within the done steps: install-phase egress is still unrestricted
(registry allowlist not yet enforced), and firewall IPs are pinned at apply
time (CDN rotation mid-run gets blocked). See the README for debugging notes
on the vz backend.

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
   dependency files. `generate --print-prompt` (keyless) emits the
   drafting prompt via `genmanifest.Prompt` for an external AI assistant
   to complete; plain `generate` calls the Claude API (BYO
   `ANTHROPIC_API_KEY`, official Go SDK, `claude-opus-4-8`) via the
   `Completer` seam (fake in tests; Ollama can slot in later). Both
   validate through the same parser/planner before the manifest is used.
   `run` itself auto-emits the keyless prompt when the repo has no
   manifest, so the assistant driving it can draft one inline and re-run.
3. `internal/plan` — `plan.Build` turns a validated manifest into a `Plan`:
   toolchain bootstrap steps + env (per package manager — only `uv` so
   far), install steps, run commands, network policy, and the port parsed
   from the open URL. Deterministic; no LLM on this path, ever.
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

## Working conventions

- Never introduce a runtime dependency (Python, Node, etc.) in the orchestrator itself — single static Go binary, always.
- Prefer boring, auditable dependencies; this tool asks users to trust it with code execution.
- Judge every feature against the target user: someone who cannot set up a dev environment.
- Build with `scripts/build.sh`, not bare `go build` — the binary must be codesigned with the virtualization entitlement (`build/vz.entitlements`) or the vz backend won't start.
- A Stop hook (`.claude/hooks/remind-claude-md.sh`) blocks the end of a Claude session once when source files are newer than CLAUDE.md. Update the stale sections (this status list, the README Status section); if nothing is stale, `command touch CLAUDE.md` to clear the check (always use the `command` prefix: this machine's zsh profile defines a `touch` function that SSHes to a remote host).