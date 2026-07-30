# RunAnywhere

**A local sandbox for AI agents to run code in.** RunAnywhere gives a
coding agent — Claude Code, Codex, any MCP client — an ephemeral VM on
your own machine to execute code in: deny-by-default network egress, no
host filesystem access beyond what a human approved, secrets scoped
per-app in the OS keychain. It is a single static binary that installs
nothing else — no Docker, no WSL2, no runtimes.

Today, when an agent is told "clone this repo and run it", or writes a
script and executes it, that happens directly on your laptop with your
real credentials in the environment. Cloud sandboxes (E2B, Daytona,
Modal) fix this by moving execution off your machine, billed per second.
RunAnywhere keeps it local and free. The agent gets:

- **`execute_code`** — run a snippet in a reused zero-grant VM (no
  network, no secrets, no host access), with no approval round-trip.
  Runtimes: `python3`, `python+uv`, `node`, `go`, `rust`, `ruby`,
  `bash` — provisioned in the guest on demand.
- **Persistent sandbox sessions** — boot a VM once, exec in it
  repeatedly for build/test/debug loops. The isolation policy is fixed
  when the session starts and can never be widened by an individual
  exec. Sessions can mount a repo dir (or fetch a GitHub URL, no git
  needed), use a private scratch workspace, provision a runtime at
  boot, and transfer files in and out (workspace-scoped, 8 MB cap).
- **Proposed dependencies** — the agent lists the packages it wants
  (`pip`, `npm`, `gem`) in the session spec; they appear on the
  approval summary and in the digest, and install at boot with
  registry-phase egress. Sessions approved with `--registries` can also
  install mid-session (`sandbox install` / `install_packages`).

Anything that grants access — a host directory, network egress, package
registries, packages, secrets, forwarded ports — passes a human
approval gate: `sandbox preflight` emits a readable summary of what the
session wants plus a digest, the human approves in the agent's own
conversation, and `sandbox start --approved=<digest>` refuses to boot
if the policy changed since it was shown. A zero-grant session — one
that asks for nothing — starts with no ceremony at all. There is no
approval-skipping flag.

See [CLAUDE.md](CLAUDE.md) for the full project brief and
[docs/](docs/README.md) for per-package documentation.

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

## Add it to your agent (MCP)

Serve the sandbox tools to Claude Code:

```sh
claude mcp add runanywhere -- runanywhere mcp
```

For any other MCP client, register `runanywhere mcp` as a stdio server.
Tools exposed: `execute_code`, `preflight`, `sandbox_start`,
`sandbox_exec`, `install_packages`, `sandbox_write_file`,
`sandbox_read_file`, `sandbox_list_files`, `sandbox_logs`,
`sandbox_list`, `sandbox_stop`. The approval contract is enforced
server-side: `preflight` returns the summary and digest, and
`sandbox_start` refuses anything above zero-grant without a matching
digest. Every request and tool call is logged to stderr (which MCP
clients capture), or to a file with `runanywhere mcp --log-file PATH`
for a durable audit trail.

This repo also ships a Claude Code skill
([`.claude/skills/run-untrusted-repo`](.claude/skills/run-untrusted-repo/SKILL.md))
that teaches an agent *when* to reach for the sandbox — "clone and run
this", "does this repo work" — instead of installing and executing on
the host.

## CLI

```sh
# Zero-grant session: no approval needed, because it can touch nothing
runanywhere sandbox start --name scratch --runtime python3
runanywhere sandbox exec scratch -- python3 -c 'print(40+2)'

# Repo session with grants: preflight (no boot), have a human approve
# the summary, then start non-interactively with the digest
runanywhere sandbox preflight ./repo --registries --forward 8000 --json
runanywhere sandbox start ./repo --registries --forward 8000 --approved=sha256:…
runanywhere sandbox exec work -- pytest -q
runanywhere sandbox stop work

# A GitHub URL works in place of a local dir (tarball fetch, no git)
runanywhere sandbox preflight https://github.com/owner/repo --registries

# Propose dependencies: packages ride the approval summary and digest,
# and install at session start with the runtime's package manager
runanywhere sandbox preflight --runtime python3 --pkg requests --pkg 'numpy==2.1'

# Install mid-session (only in sessions approved with --registries)
runanywhere sandbox install work requests

# End-to-end backend acceptance test (first run downloads the ~600 MB
# guest base image, cached afterwards)
runanywhere selftest
```

## Examples

- [`examples/email-agent`](examples/email-agent) — an agent *in* a box:
  drafts Gmail replies (never sends), confined by the `email-gmail` and
  `llm-anthropic` capabilities to those two APIs and nothing else.
- [`examples/long-running-process`](examples/long-running-process) — a
  heartbeat server that keeps its counters where each lifecycle
  transition proves something different, plus a step-by-step manual test
  of `--persist`, `pause`/`resume`, `stop`/`resume` and managed
  processes.

## Development

```sh
./scripts/build.sh   # go build + codesign with the virtualization entitlement
go test ./...
go vet ./...
```

Build with `scripts/build.sh`, not bare `go build` — the macOS backend
(a real Linux VM on Virtualization.framework) needs the binary signed
with the virtualization entitlement.

Debugging the macOS backend:

- `RUNANYWHERE_DEBUG_KEEP=1 runanywhere sandbox start …` keeps each
  instance's state dir (console log, disk, and an SSH key written as
  `debug_id`) after teardown instead of deleting it.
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
boring and auditable, and every feature judged against the primary user —
an agent driving the CLI or MCP surface on an operator's behalf, with
the human owning approval. Containment beats convenience wherever the
two pull against each other: anything that blurs what the sandbox will
and won't allow is the wrong trade, because running unread code is the
whole reason to reach for this.
