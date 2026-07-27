# RunAnywhere

## What this project is

An open source tool that empowers AI agents to run code locally on the user's machine, safely. An agent (Claude Code, Codex, any MCP client) gets an ephemeral VM sandbox with deny-by-default network egress and no host filesystem access beyond what a human approved: `execute_code` for zero-grant snippets, and persistent sessions for build/test/debug loops on a repo — point one at a GitHub URL or a local dir, declare the runtime and packages the work needs, and iterate inside the VM. The same binary works for a human at a terminal.

**One-line pitch:** "the sandbox your agent runs code in — locally, on your machine, with nothing else on it touched."

**Motivation:** AI assistants made it trivial to produce code and no easier to trust it. There is now far more code worth running than there is code worth trusting, and no local tool closes that gap without asking the user to install a container stack first.

**Hard constraint that shapes everything:** the user installs NOTHING except RunAnywhere itself. No Docker, no WSL2 pre-install, no runtimes. RunAnywhere must bundle or bootstrap its own isolation layer on every platform. This is the one thing nothing else in the space does, so it is non-negotiable — and it is hardest to honour on Windows, which is exactly where the risk sits.

**The primary user is an AI coding agent executing code on its operator's machine.** "Clone this repo and run it", "write a script and run it", "does this project's test suite pass" — today all of that happens unsandboxed, on a laptop, with real credentials in the environment. There is no good local answer: the funded competition (E2B, Daytona, Modal, Cloudflare Dynamic Workers) is cloud-first and billed per second. Local-first + zero-install + declarative egress + keychain-scoped secrets is unoccupied ground. This user also solves our distribution problem — their agent installs RunAnywhere because its operator said so, instead of a stranger being asked to trust an unfamiliar binary. The human operator appears in exactly one place: approval. Everything else is designed to be driven non-interactively by the agent, and every command has to fail with an error an agent can act on.

**What this means for design decisions:** the pre-flight approval screen and the deny-by-default egress policy are the product, not safety hygiene bolted onto a convenience tool. Convenience is the axis where cloud sandboxes and hosted links beat us; containment and legibility are the axis where nothing else competes. When a feature trades a legible security story for a smoother experience, the security story wins.

## The session model (the product surface)

A session is a **fixed, human-approved policy** (`session.Spec`) plus one VM held by a background daemon. The spec declares everything the sandboxed code will ever be able to touch:

- **repo dir** — a local checkout (or a fetched GitHub URL) mounted read-write at `/app`; absent, a private scratch workspace that dies with the session
- **runtime** — a toolchain provisioned at boot (`python3`, `python+uv`, `node`, `go`, `rust`, `ruby`, `bash`); grants no capability, so it is not part of the approval digest
- **packages** — dependencies the agent proposes; installed at boot by the runtime's package manager (pip, npm, gem) with install-phase egress. Agent-chosen code entering the guest IS a grant: the list rides the approval summary and the digest
- **network** — egress allowlist (deny-by-default), and/or `--registries`, which today turns the egress firewall OFF for the whole session (all egress, not just registries — see the known gap in the status section)
- **secrets** — names only; values resolved from the OS keychain / environment, injected as env vars, never on disk or argv
- **ports** — guest ports forwarded to localhost
- plus operational knobs (idle timeout, max-age lifetime cap) that grant nothing

Approval has two forms, same facts: the interactive TTY prompt on `sandbox start`, or the agent path — `sandbox preflight [--json]` emits the summary + a spec digest, a human approves in the agent's conversation, and `start --approved=<digest>` refuses on drift. A **zero-grant** spec (nothing granted at all) starts with no ceremony — that is what makes `execute_code` a single tool call. `confirm` hard-fails on non-TTY stdin; there is no approval-skipping flag. Once running, no exec can widen the policy; mid-session package installs (`sandbox install` / `install_packages`) are permitted only when the approved policy already allows registries.

## Security posture

This is the headline feature, not a footnote. A user who wanted convenience alone has cheaper options; the reason to reach for RunAnywhere is that it will run code you have not read.

- Untrusted code + agent-proposed specs = treat every repo and every agent request as potentially adversarial toward the human's machine and toward the approval flow.
- Strict, legible sandbox policy: no host filesystem access except the approved repo dir; runtime network deny-by-default except the approved allowlist. Install egress is approved explicitly — boot-time package installs, or session-wide via `--registries` (which today opens ALL egress for the session, not just registries; see the known gap).
- **Pre-flight approval screen** before anything runs — a human-readable summary ("This session wants: your repo mounted at /app, packages requests and numpy via pip, network access to api.anthropic.com, your ANTHROPIC_API_KEY") with a digest that start refuses to boot without.
- Secrets live in the OS keychain (`runanywhere secret set` stores them there, reading the value from stdin so it never touches argv), injected as env vars at launch, scoped per-app.
- Agent-supplied package names pass a strict character-set validator and are quoted into RunAnywhere-authored install commands — no flag smuggling, no shell syntax.

## Build order and current status (updated 2026-07-23)

The project is a working end-to-end agent sandbox on macOS. The per-package docs in `docs/` are the detailed source of truth — keep them current alongside this summary (the README deliberately carries no status section).

1. ✅ Sandbox backend interface + macOS backend — `internal/sandbox` (backend
   seam + in-memory fake) and `internal/sandbox/vz`: a real Linux VM on Apple
   Virtualization.framework (Ubuntu cloud image, APFS-cloned disks,
   cloud-init, virtio-fs mounts, exec + port forwarding over SSH), plus
   deny-by-default nftables egress enforcement in the run phase.
   `runanywhere selftest` is the backend's e2e acceptance test and passes.
2. ✅ The agent-execution surface (2026-07-21/22): persistent sandbox
   sessions (`internal/session` — a detached daemon per session behind a
   unix-socket JSON protocol, digest-checked approval, zero-grant fast
   path, repo-optional scratch workspaces, workspace-scoped file transfer
   with an 8 MB cap, idle/max-age lifecycle), the MCP server
   (`internal/mcpserver`, `runanywhere mcp`, digest enforced server-side,
   `execute_code` as the code-interpreter shape), secrets (macOS keychain +
   env injection, `internal/secrets`), GitHub fetch without git
   (`internal/fetch`), and the `run-untrusted-repo` Claude Code skill
   (`.claude/skills/run-untrusted-repo/SKILL.md`).
3. ✅ Language/package expansion + proposed installs (2026-07-23):
   `internal/toolchain` now provisions python3, python+uv, node, go, rust,
   ruby, and bash, and maps package installs per runtime (pip/npm/gem)
   behind a validated package-name alphabet. `Spec.Packages` lets an agent
   propose dependencies that ride the approval summary and digest and
   install at boot; `sandbox install` / `install_packages` cover
   mid-session installs in registries-approved sessions. The MCP server
   logs every request/tool call (stderr by default, `--log-file` for a
   durable audit trail). `sandbox preflight`/`start` and the MCP
   `repo_dir` argument accept a github.com URL directly.
4. ⬜ The Linux backend (fastest to iterate on; CI-friendly) — and its secret
   store (`internal/secrets` currently has a darwin keychain impl + stub).
   Worth more than its position suggests: the wedge user's agent is often
   running on Linux or in CI, so this is the platform that serves the
   primary user, not just the easy one.
5. ⬜ Windows backend; then prebuilt per-stack base images, memory/disk
   caps, save/restore, real signing/notarization, Wasm tier exploration.

**Removed (2026-07-23): the `runanywhere.md` manifest and the
manifest-driven `run` flow.** `internal/manifest`, `internal/genmanifest`,
`internal/plan`, `internal/preflight`, `internal/orchestrator` and the
`run`/`plan`/`validate`/`generate` commands are gone. RunAnywhere no longer
looks for a manifest inside a repo; sessions are the only execution
surface, and the agent driving RunAnywhere decides build/serve commands
itself (via exec) instead of a manifest declaring them. The session spec
absorbed the manifest's approval-relevant facts (network, secrets, ports,
packages); the approval contract (digest, no-skip) carried over unchanged.
Build-failure recovery likewise lives with the external assistant debugging
through sessions — there is no LLM call anywhere in RunAnywhere.

Known gaps within the done steps: install/registry egress is unrestricted —
there is no registry allowlist, so a session approved with `--registries` runs
with the egress firewall off for ALL of its user commands, not just the install
phase (the approval screen and `--registries` help now say this plainly rather
than implying "registries only"). Firewall IPs are also pinned at apply time
(CDN rotation mid-run gets blocked). See the README for debugging notes on the
vz backend.

### Positioning risks to keep in view

Not blockers, but they should inform what gets built next. Revisit when a
step completes.

- **Windows carries the whole thesis.** "Installs nothing" is the claim
  nothing else can match, and Windows is where much of the agent-operator
  population is — yet Hyper-V is absent on Home edition and WSL2 costs a
  reboot. If the constraint cannot be honoured there, the pitch narrows to
  developers on Unix. Worth a throwaway spike well before step 5 rather
  than discovering it at step 5.
- **The long tail of builds is what kills tools in this genre.** Vagrant
  did exactly "clone a repo, run one command, get the app running," was
  everywhere for four years, and died to the maintenance cost of arbitrary
  environments. RunAnywhere deliberately does not own builds: the
  assistant driving it does, through sessions. That keeps us keyless and
  out of the environment-maintenance business, but it means the long-tail
  story is only as good as the session tooling the assistant gets
  (runtimes, package installs, logs, file transfer) — judge new session
  features by whether they help an agent debug repo #500.
- **The isolation primitive is commoditising underneath us.** Apple's
  `container` reached 1.0 in June 2026 doing VM-per-workload on
  Virtualization.framework, and microsandbox does local microVMs via
  libkrun. Neither is a competitor (both want OCI images and target
  developers), but `internal/sandbox/vz` should stay behind the
  `sandbox.Backend` seam precisely so it can be swapped if maintaining our
  own boot path stops paying for itself.

## Codebase guide

### The flow of a session

`cmd/runanywhere/main.go` dispatches; `sandboxcmd.go` holds the session
CLI; `mcpcmd.go` serves the same surface over MCP; `secretcmd.go` is the
`secret set` command that seeds the keychain.

1. `internal/fetch` — only when the target is a github.com URL: resolves
   it to a local cache dir via tarball download + extraction (deliberately
   no git dependency); local dirs are used in place. `fetch.Download`
   wipes the destination on re-fetch, so nothing durable belongs in a
   fetched checkout.
2. `internal/session` — `Spec` (the policy), `Spec.Render()` (approval
   screen), `Spec.Digest()` (what `--approved` checks), `Start` (spawns
   the detached daemon), `RunDaemon` (boots the VM, provisions the
   runtime via `internal/toolchain`, installs approved packages, forwards
   ports, then serves the socket protocol: exec / install / file ops /
   stop).
3. `internal/toolchain` — runtime requests → deterministic setup commands
   + env, and package lists → validated package-manager install commands.
4. `internal/secrets` — per-app keychain storage; sessions resolve values
   via `session.ResolveSecrets` (keychain, then environment — never a
   prompt) and hand them to the daemon through its process environment.
5. `internal/sandbox` — `ForHost()` (select.go) returns the backend
   registered for this GOOS; `main.go`'s `init` registers `vz.New` for
   darwin. The seam is `Backend`/`Instance`/`Spec`/`Command` in sandbox.go —
   the session layer never touches a hypervisor directly.
6. `internal/mcpserver` — the session surface as MCP tools over stdio
   (`preflight`, `sandbox_start/exec/…`, `install_packages`,
   `execute_code`), digest enforced server-side, request/tool-call
   logging to stderr or `--log-file`.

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

- `sandbox.Spec` is derived entirely from the human-approved session spec;
  backends must never widen it.
- `AllowRegistries` is set on toolchain-provisioning and package-install
  commands, and on user commands only when the approved spec allows
  registries — the session daemon owns that decision, and no exec or
  install can widen the policy after approval.
- Packages are a grant: agent-proposed package lists must stay in the
  approval summary and the digest, and the only agent input that reaches
  an install command line is a package name that passed
  `toolchain.ValidatePackages`. When packages are declared the digest also
  folds in the runtime's package manager (pip/npm/gem), so an approved
  `pip install requests` cannot be started as `npm install requests` (a
  different package) under the same digest — the runtime is otherwise
  excluded from the digest.
- Secret values exist only in memory and as sandbox env vars: never on
  disk, never in argv, never in the repo dir, never in MCP tool traffic
  (names only).
- Toolchain state (venvs, caches, npm prefixes) goes on the guest's own
  disk via runtime `Env`, not the shared /app mount — heavy small-file IO
  over Apple's virtio-fs is slow and flaky.
- The workspace is always mounted at `/app` in the guest
  (`session.GuestAppDir`, mirrored by the vz backend's constant).
- Session file ops never reach outside the workspace mount
  (symlink-escape safe, 8 MB cap).
- `execute_code` only ever runs in a zero-grant session — that is what lets
  it auto-start with no approval. It must verify this on *every* path: when
  reusing an existing `exec-<runtime>` session it re-checks
  `state.Spec.ZeroGrant()` and refuses a session something else claimed with
  a grant, not just when booting a fresh one.

Per-package docs live in `docs/` (one markdown file per internal
package, plus an index); keep them current when a package's surface or
invariants change.

### Building, testing, verifying

- `go test ./...` and `go vet ./...` run everywhere with no entitlement —
  unit tests use `internal/sandbox/sandboxtest` (in-memory fake backend)
  and pure-logic tests in each package. All green as of 2026-07-23.
- Anything touching the real VM path needs `./scripts/build.sh` (go build +
  codesign with `build/vz.entitlements`), then `./runanywhere selftest` —
  the backend's e2e acceptance test: boot, exec, repo mount, and all three
  egress-policy cases. First run downloads a ~600 MB base image (cached).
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

- Never introduce a runtime dependency (Python, Node, etc.) in RunAnywhere itself — single static Go binary, always. Runtimes exist only inside the guest, provisioned by `internal/toolchain`.
- Prefer boring, auditable dependencies; this tool asks users to trust it with code execution.
- Judge every feature against the primary user: an agent driving the CLI/MCP surface on an operator's behalf. Ergonomics belong to the agent; approval belongs to the human. A feature that serves neither is out of scope.
- Build with `scripts/build.sh`, not bare `go build` — the binary must be codesigned with the virtualization entitlement (`build/vz.entitlements`) or the vz backend won't start.
- A Stop hook (`.claude/hooks/remind-claude-md.sh`) blocks the end of a Claude session once when source files are newer than CLAUDE.md. Update the stale sections (this status list, the `docs/` package docs); if nothing is stale, `command touch CLAUDE.md` to clear the check (always use the `command` prefix: this machine's zsh profile defines a `touch` function that SSHes to a remote host).
