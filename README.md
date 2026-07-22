# RunAnywhere

Run someone else's repo safely on your own machine. Point RunAnywhere at a
GitHub URL; it builds the app in an ephemeral VM sandbox with
deny-by-default network egress and no host filesystem access beyond a
declared data folder, then opens it in your browser — the only thing you
install is RunAnywhere itself. No Docker, no WSL2, no runtimes.

Two users, in priority order:

- **You have a coding agent that was told "clone this repo and run it."**
  Today that runs unsandboxed on your laptop with your real credentials in
  the environment. RunAnywhere gives it a local, zero-install VM to do that
  in, with an egress allowlist and per-app keychain secrets. Comparable
  sandboxes — E2B, Daytona, Modal — are cloud-first and billed per second.
  Every command here is drivable non-interactively, so the agent can run
  the whole flow and only the approval step stops for a human.
- **Someone sent you a GitHub URL and you are not a developer.** Paste it,
  read a one-screen summary of what the app wants (runtime, secrets,
  network, data folder), approve once, and it opens in your browser.

Both paths go through the same two gates: a human-readable pre-flight
approval screen, and a sandbox that starts with nothing allowed.

See [CLAUDE.md](CLAUDE.md) for the full project brief, settled design
decisions, and the v1 manifest format.

## Status

Working end-to-end on macOS for repos that carry a manifest — fetch,
approve, build, serve, open — with the containment story enforced rather
than promised. Per-package detail:

- **Manifest** (`internal/manifest`) — parser + validation for
  `runanywhere.md`, verified against the canonical reference app.
- **Plan** (`internal/plan`) — deterministic manifest → execution plan
  (install steps, run commands, network policy, data mounts, port).
- **Pre-flight** (`internal/preflight`) — the human-readable approval
  screen shown before anything runs.
- **Fetch** (`internal/fetch`) — GitHub tarball download and extraction
  (no git required on the user's machine), with zip-slip/symlink-escape
  protection and a decompression-bomb cap.
- **Sandbox interface** (`internal/sandbox`) — the backend seam every
  platform implements, plus an in-memory fake for tests.
- **macOS backend** (`internal/sandbox/vz`) — a real Linux VM on Apple
  Virtualization.framework: Ubuntu cloud image downloaded once and
  converted qcow2→raw in pure Go, APFS-cloned per-instance disks,
  cloud-init provisioning, virtio-fs mounts for repo + data dirs, exec
  and port forwarding over SSH (guest IP discovered from the macOS DHCP
  lease table). `runanywhere selftest` boots one and runs a command in
  it. Requires the binary to be signed with the virtualization
  entitlement — build with `scripts/build.sh`, not bare `go build`.
- **Egress enforcement** (`internal/sandbox/vz/firewall.go`) — when
  execution transitions from install (registry access) to run, the
  backend applies a deny-by-default nftables policy inside the guest:
  loopback, established flows, DNS to the NAT gateway, and the resolved
  IPs of the manifest's allowed hostnames. Known limitations: IPs are
  pinned at apply time (CDN rotation mid-run gets blocked), install-phase
  egress is still unrestricted, and open DNS to the gateway remains a
  covert-channel risk.
- **Secrets** (`internal/secrets`) — stored per-app in the macOS login
  keychain via `/usr/bin/security` (value passed over stdin, never argv),
  prompted once with hidden input, injected into the sandbox env only.
- **Orchestrator** (`internal/orchestrator`) — executes a plan against any
  backend: install with registry-only network, serve with the manifest
  allowlist, forward the port, tear down cleanly.
- **Manifest generation** (`internal/genmanifest`) — `runanywhere
  generate` drafts a `runanywhere.md` for a repo that doesn't have one
  from its README.md/CLAUDE.md, dependency files, and file tree. It is
  **keyless**: RunAnywhere emits the drafting instructions and repo
  context for an external AI assistant (Claude Code, Codex, a local
  model) already driving it and does no LLM work itself — the assistant
  writes the manifest. The result is a reviewable draft, validated
  through the same parser and planner `run` uses, and running it still
  goes through the pre-flight approval screen. `run` on a repo with no
  manifest auto-emits the same drafting prompt itself, so an assistant
  driving `run` can write the manifest inline and re-run.
- **Agent-first approval** (`runanywhere plan` + `run --approved`) — the
  human gate moved to where the human actually is. `plan [--json]`
  resolves, validates, and plans a target without booting anything and
  reports the pre-flight facts, the resolved repo dir, and a **plan
  digest** (sha256 over the canonical plan JSON). An agent shows the
  summary in its own conversation, the human approves there, and
  `run --approved=<digest> <dir>` recomputes the digest and refuses to
  start if the plan changed since it was shown. Approval binds to the
  resolved dir, never a URL (re-fetching could swap the code under an
  approval). The interactive prompt now requires a real TTY — piped
  input is not consent — and the old `--yes` escape hatch is gone.
- **Sandbox sessions** (`internal/session`, `runanywhere sandbox …`) —
  boot a VM once, exec in it repeatedly: `preflight`, `start`, `exec`,
  `logs`, `list`, `stop`. A detached daemon (hidden `sandbox-daemon`
  command, spawned per session) holds the VM across CLI invocations and
  serves a JSON-over-unix-socket protocol from the session's state dir.
  The isolation policy — egress allowlist, registry access, forwarded
  ports, secret names, extra env — is declared at `start`, shown on the
  same digest-checked approval flow as `run`, and can never be widened
  by an individual `exec`. The repo dir is optional: without one the
  session gets a private scratch workspace at `/app` that is removed
  with it, and a spec that grants nothing at all — no dir, no network,
  no registries, no secrets, no forwarded ports — is **zero-grant** and
  starts without the approval ceremony, because there is nothing a
  human could meaningfully approve. A `--runtime` (python3, node,
  python+uv — `internal/toolchain`, the same requests `plan.Build`
  emits) is provisioned at boot from fixed RunAnywhere-authored
  commands and grants nothing to the code that runs after. The daemon
  protocol also carries workspace-scoped file transfer (`write_file`,
  `read_file`, `list_files`; symlink-escape safe, 8 MB cap). Lifecycle:
  idle timeout (default 30 min) shuts the VM down, `--max-age` caps
  total lifetime, a crashed daemon leaves a state dir that `list`
  reports as dead and `stop` reaps. Secret values reach the daemon via
  its process environment only (never disk, never argv). Boot ~11 s
  when the base image is cached; each `exec` ~0.1 s.
- **MCP server** (`internal/mcpserver`, `runanywhere mcp`) — the session
  surface over the Model Context Protocol (stdio), for Claude Desktop
  and any other MCP client: `preflight`, `sandbox_start`,
  `sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`,
  `sandbox_list_files`, `sandbox_logs`, `sandbox_list`, `sandbox_stop`,
  and `execute_code` — the code-interpreter shape: run a snippet in a
  reused zero-grant session (no network, no secrets, no host access),
  no approval round-trip needed. Same approval contract for everything
  above zero-grant: `preflight` returns the human-readable summary plus
  the digest as a tool result, and `sandbox_start` refuses without a
  matching digest. Hand-rolled newline-delimited JSON-RPC 2.0 — no new
  dependencies.
- **Claude Code skill**
  (`.claude/skills/run-untrusted-repo/SKILL.md`) — teaches an agent
  *when* to reach for RunAnywhere ("clone and run this", "does this
  repo work") and encodes the plan → human approval → `run --approved`
  flow, with the sandbox as the default rather than `pip install` on
  the host.
- **CLI** (`cmd/runanywhere`) — `run`, `plan`, `sandbox`, `mcp`,
  `validate`, `generate`, `selftest`, `version`.

Per-package documentation lives in [`docs/`](docs/README.md).

Not built yet (in build order): install-phase registry restriction, the
Linux rootless backend (and its secret store), Windows. On the agent
surface: prebuilt per-stack guest base images, per-session memory/disk
caps and VM save/restore, and real signing/notarization.

## Install

Prebuilt binaries are on the [releases
page](https://github.com/BenhamOT/run-anywhere/releases) for macOS
(arm64/amd64) and Linux (amd64/arm64):

```sh
curl -fsSL -o runanywhere.tar.gz \
  https://github.com/BenhamOT/run-anywhere/releases/latest/download/runanywhere_<tag>_darwin_arm64.tar.gz
tar -xzf runanywhere.tar.gz && sudo mv runanywhere /usr/local/bin/
```

The macOS binaries are codesigned with the virtualization entitlement.
Until releases carry a Developer ID signature, a binary downloaded via a
**browser** is quarantined by Gatekeeper — install via `curl` as above
(the CLI doesn't set the quarantine attribute), or clear it with
`xattr -d com.apple.quarantine runanywhere`.

To serve the sandbox tools to Claude Code as an MCP server:

```sh
claude mcp add runanywhere -- runanywhere mcp
```

Releases are cut by pushing a `v*` tag; see
[`.github/workflows/release.yml`](.github/workflows/release.yml) for the
build/sign/notarize pipeline and the repo secrets that enable Developer
ID signing.

## Try it (from source)

```sh
./scripts/build.sh   # go build + codesign with the virtualization entitlement

# Check a manifest and preview the approval screen
./runanywhere validate path/to/app

# Boot a sandbox VM and run a command in it (first run downloads
# the ~600 MB guest base image, cached afterwards)
./runanywhere selftest

# Fetch + approve + run
./runanywhere run https://github.com/owner/repo

# Draft a runanywhere.md for a repo that doesn't have one.
# Keyless: prints instructions for a local AI assistant to complete —
# RunAnywhere makes no API call. The assistant writes the manifest to the
# repo dir the output names, then runs it from that local path.
./runanywhere generate https://github.com/owner/repo

# Agent flow: plan (no boot), have a human approve the summary, then run
# non-interactively with the digest — against the resolved dir, not the URL.
./runanywhere plan --json https://github.com/owner/repo
./runanywhere run --approved=sha256:… /path/plan/reported

# Persistent session: boot once, exec repeatedly (build/test/retry loops)
./runanywhere sandbox preflight ./repo --registries --json
./runanywhere sandbox start ./repo --registries --approved=sha256:…
./runanywhere sandbox exec work -- pytest -q
./runanywhere sandbox stop work

# Serve the session tools to Claude Desktop & other MCP clients
./runanywhere mcp
```

## Development

```sh
go test ./...
go vet ./...
```

Debugging the macOS backend:

- `RUNANYWHERE_DEBUG_KEEP=1 runanywhere run …` keeps each instance's
  state dir (console log, disk, and an SSH key written as `debug_id`)
  after teardown instead of deleting it.
- `runanywhere debugvm <dir>` (hidden command) boots a sandbox around a
  local dir and executes stdin lines in it one at a time; a line
  `:firewall host1,host2` applies the egress policy the way the run
  phase would.
- Guest processes occasionally die with spurious SIGILL/EIO under heavy
  IO (observed rarely; the disk attachment now pins cached+fsync modes
  and the firewall apply retries). If an install step dies with
  "exited without exit status", re-run — and capture the console log
  with `RUNANYWHERE_DEBUG_KEEP` if it recurs.

Conventions: single static Go binary, stdlib-only unless a dependency is
boring and auditable, and every feature judged against both users — an
agent driving the CLI on an operator's behalf, and a human who cannot set
up a dev environment. Containment beats convenience wherever the two pull
against each other: anything that blurs what the sandbox will and won't
allow is the wrong trade, because running unread code is the whole reason
to reach for this.
