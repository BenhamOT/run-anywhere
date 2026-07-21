# RunAnywhere

Paste a GitHub URL, get a running app, no setup. RunAnywhere clones a repo,
builds it in an ephemeral sandbox on your own machine, and opens it in your
browser — the only thing you install is RunAnywhere itself.

See [CLAUDE.md](CLAUDE.md) for the full project brief, settled design
decisions, and the v1 manifest format.

## Status

Early scaffold. Working today:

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
  from its README.md/CLAUDE.md, dependency files, and file tree. Two
  paths share the same format spec and context collection:
  `generate --print-prompt` is **keyless** — RunAnywhere emits the
  drafting instructions for an external AI assistant (Claude Code, Codex,
  a local model) that is already driving it, and does no LLM work itself;
  plain `generate` calls the Claude API with your own `ANTHROPIC_API_KEY`
  (official Go SDK, no hosted proxy) and feeds validation errors back for
  up to three attempts. Either way the result is a reviewable draft,
  validated through the same parser and planner `run` uses, and running
  it still goes through the pre-flight approval screen. `run` on a repo
  with no manifest auto-emits the keyless drafting prompt itself, so an
  assistant driving `run` can write the manifest inline and re-run.
- **CLI** (`cmd/runanywhere`) — `run`, `validate`, `generate`, `version`.

Per-package documentation lives in [`docs/`](docs/README.md).

Not built yet (in build order): install-phase registry restriction, the
Linux rootless backend (and its secret store), the LLM fallback agent
for build-failure recovery, Windows.

## Try it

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
# Keyless: print instructions for a local AI assistant to complete —
# RunAnywhere makes no API call. The assistant writes the manifest to the
# repo dir the output names, then runs it from that local path.
./runanywhere generate --print-prompt https://github.com/owner/repo

# Or draft it directly with your own Claude API key
export ANTHROPIC_API_KEY=sk-ant-...
./runanywhere generate https://github.com/owner/repo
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
boring and auditable, and every feature judged against a user who cannot
set up a dev environment.
