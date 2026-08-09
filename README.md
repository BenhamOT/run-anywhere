# RunAnywhere — a local sandbox for AI coding agents

[![Release](https://img.shields.io/github/v/release/BenhamOT/run-anywhere?sort=semver)](https://github.com/BenhamOT/run-anywhere/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Go 1.25+](https://img.shields.io/badge/go-1.25%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Platform: macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)](#platform-support)

**Give an AI coding agent — [Claude Code](https://claude.com/claude-code),
Codex, Cursor, or any other MCP client — an ephemeral Linux sandbox on your own
machine to execute code in, instead of running it on your laptop.** Network
denied by default, no host filesystem access beyond a directory a human
approved, secrets scoped per-checkout in the OS keychain. One static Go binary
and nothing else to install: no Docker, no WSL2, no container runtime, no cloud
account.

AI assistants made it trivial to produce code and no easier to trust it. There
is now far more code worth running than there is code worth reading first, and
RunAnywhere is the local answer to the gap: a sandbox an agent can drive
itself, with the one decision that matters — what it may touch — left to you.

- **Nothing to install but the binary** — no Docker Desktop, no WSL2, no
  hypervisor to set up. RunAnywhere brings its own isolation layer.
- **Deny-by-default network egress** — the sandbox reaches only the hosts a
  human granted, and package registries are a grant of their own rather than
  an open door.
- **Approval with a digest** — the agent proposes a policy, you read a plain
  summary of it, and nothing boots until you approve. No flag skips it.
- **Real isolation** — a Linux VM on Virtualization.framework on macOS;
  rootless kernel namespaces on Linux. [Details](#platform-support).
- **Runtimes on demand** — `python3`, `python+uv`, `node`, `go`, `rust`,
  `ruby`, `bash`, with `pip` / `npm` / `gem` installs behind the same approval.
- **Secrets from the OS keychain** — injected into the sandbox by name, never
  written to disk, argv, or MCP traffic.
- **Local and free** — Apache 2.0, no metering, no API key, no account. Your
  code and your credentials never leave the machine.

**Contents** — [Quick start](#quick-start) · [What the agent
gets](#what-the-agent-gets) · [Approval](#approval) · [CLI](#cli) · [Platform
support](#platform-support) · [How it compares](#how-it-compares) ·
[FAQ](#faq) · [Development](#development)

## Quick start

Requires macOS on Apple Silicon or Intel, or Linux on x86-64 or arm64 — see
[platform support](#platform-support).

**1. Install** from the [releases
page](https://github.com/BenhamOT/run-anywhere/releases):

```sh
TAG=v0.1.0        # the tag from the releases page
ARCH=darwin_arm64 # darwin_amd64 on an Intel Mac; linux_amd64 or linux_arm64 on Linux
curl -fsSL -o runanywhere.tar.gz \
  "https://github.com/BenhamOT/run-anywhere/releases/download/${TAG}/runanywhere_${TAG}_${ARCH}.tar.gz"
tar -xzf runanywhere.tar.gz && sudo mv runanywhere /usr/local/bin/
```

Downloading via a **browser** instead gets you a Gatekeeper quarantine until
releases carry a Developer ID signature — clear it with `xattr -d
com.apple.quarantine runanywhere`. Building from source (Go 1.25+) works too:
`./scripts/build.sh`.

**2. Hand it to your agent** — for any other MCP client, register
`runanywhere mcp` as a stdio server:

```sh
claude mcp add runanywhere -- runanywhere mcp
```

**3. Ask the agent to run something.** Prompts like these send it to the MCP
server instead of your shell:

> Use runanywhere to work out X in a Python sandbox.
>
> Boot a runanywhere sandbox on this repo with pytest installed, then run the
> test suite in it.
>
> Clone https://github.com/owner/repo into a runanywhere sandbox and see if it
> builds.
>
> Start the dev server in a runanywhere sandbox with port 8000 forwarded.

The first prompt is zero-grant and just runs. The rest want a repo mount,
packages, a network grant or a forwarded port, so the agent will show you a
summary of exactly what the VM may touch and wait for your approval before
anything boots. The first boot downloads a ~600 MB Ubuntu base image and
caches it; `runanywhere selftest` warms that cache and verifies the whole path
end to end.

To make an agent reach for the sandbox *without being asked*, copy the
[`use-runanywhere` skill](.claude/skills/use-runanywhere/SKILL.md) into your
project's `.claude/skills/` (or `~/.claude/skills/`). It teaches an agent when
to sandbox and how to drive the approval flow.

## What the agent gets

Once it is registered, the agent has an MCP server whose tools write and run
code inside the local VM: one-shot snippets in a throwaway zero-grant box
(`execute_code`), or a longer-lived session it can exec in, install packages
into, read and write files in, and run a dev server inside — on a local repo,
a fetched GitHub URL, or a private scratch workspace. Runtimes (`python3`,
`python+uv`, `node`, `go`, `rust`, `ruby`, `bash`) are provisioned on demand,
egress stays deny-by-default unless a human granted hosts or a capability, and
a session started with persistence becomes a durable environment it can resume
later instead of rebuilding.

The tools are listed in [docs/mcpserver.md](docs/mcpserver.md). Every request
and tool call is logged to stderr, or to `runanywhere mcp --log-file PATH` for
a durable audit trail.

## Approval

**You decide what the VM can reach.** The agent proposes the policy — a host
directory, egress hosts, packages, capabilities, secrets, forwarded ports, a
disk that outlives the session — and `preflight` shows it to you as a readable
summary plus a digest. Nothing boots until you approve; `--approved=<digest>`
refuses if the policy changed since you read it; no command can widen it
afterwards. A session that asks for nothing skips the prompt, and there is no
flag that skips it otherwise.

## CLI

The same binary is a normal command-line tool; `runanywhere sandbox help` is
the full reference.

```sh
# Zero-grant session: no approval needed, because it can touch nothing
runanywhere sandbox start --name scratch --runtime python3
runanywhere sandbox exec scratch -- python3 -c 'print(40+2)'

# With grants: preflight (nothing boots), have a human approve the summary,
# then start with the digest it printed. A GitHub URL works as the dir, and
# the session is named "work" unless you pass --name.
runanywhere sandbox preflight ./repo --registries --forward 8000 --pkg pytest
runanywhere sandbox start ./repo --registries --forward 8000 --pkg pytest \
  --approved=sha256:…

# Words after -- are one command's argv, passed through as given; shell
# syntax means asking for a shell
runanywhere sandbox exec work -- sh -c 'cd /app && pytest -q | tail -5'

# Anything meant to keep running is a process, not an exec
runanywhere sandbox process start work web --ready-port 8000 -- npm run dev
runanywhere sandbox process logs work web
runanywhere sandbox process restart work web   # pick up code you just changed

# Needs one more host than it was approved for? Change the policy and have
# the human approve the change — only what you pass moves, and it restarts
# the box under the new policy (a --persist one keeps its disk).
runanywhere sandbox update work --allow api.github.com --dry-run

# Lifecycle: list reports status and why anything stopped
runanywhere sandbox list
runanywhere sandbox pause work   # also: resume, stop, destroy
```

Secrets go in the keychain, read from stdin so no value reaches argv or shell
history, and are injected by name (`--secret NAME`):

```sh
printf %s "$TOKEN" | runanywhere secret set --repo ./repo MY_TOKEN
```

And `runanywhere ui` is the human's window: a loopback-only web UI that
lists every sandbox on the machine, shows each one's full approved policy,
controls its lifecycle, edits policies through the same re-approval path as
`sandbox update`, and holds the approval queue agents can raise requests
into. It can see and stop boxes but cannot run commands in them, touch
their files, or start new ones. It prints a single-use link authenticated
by a bearer token (never in a URL after that first click) and serves
127.0.0.1 only — reach it from another machine with `ssh -L`.

## Platform support

Both backends give the same session surface, the same approval flow and the
same Ubuntu 24.04 environment inside. They differ in what does the
containing.

- **macOS** — a real Linux VM on Virtualization.framework (Ubuntu cloud
  image, APFS-cloned disks, cloud-init, virtio-fs mounts, exec and port
  forwarding over SSH, deny-by-default nftables egress inside the guest).
- **Linux** — a rootless container of kernel namespaces: user, mount, pid,
  net, ipc and uts, with your account mapped to uid 0 inside and an
  overlay of a shared Ubuntu base image as its root. Its network namespace
  is empty — no interface, no route, no resolver — and the only way out is
  a proxy whose every connection is checked against the approved allowlist
  **by hostname**, on your side of the boundary.

  Still nothing to install: no Docker, no runtime, not even a setuid
  helper. What the kernel does need is unprivileged user namespaces
  (Ubuntu 24.04+ ships an AppArmor policy that blocks them — RunAnywhere
  says so and names the sysctl) and unprivileged overlayfs, i.e. Linux
  5.11 or newer.
- **Windows** — planned next, and the hardest place to honour "installs
  nothing".

The Linux boundary is namespaces rather than a VM, so the kernel is shared
with the host: a weaker wall than macOS's, and the strongest one available
without asking you to install a hypervisor. Its egress control is the
stricter of the two.

## How it compares

|                    | RunAnywhere                              | Cloud sandboxes (E2B, Daytona, Modal)   | Docker / devcontainers                 |
| ------------------ | ---------------------------------------- | --------------------------------------- | -------------------------------------- |
| Where code runs    | your machine                             | someone else's                          | your machine                           |
| To install first   | one static binary                        | nothing — but an account and an API key | a container runtime                    |
| Cost               | free, unmetered                          | billed per second of runtime            | free                                   |
| Network egress     | denied by default, human-approved hosts  | generally open                          | open unless you configure otherwise    |
| Host filesystem    | one approved directory                   | n/a — nothing of yours is there         | whatever you bind-mount                |
| Secrets            | OS keychain, injected by name            | uploaded to the provider                | your problem                           |
| Driven by          | an agent over MCP, or you at a terminal  | an SDK, usually from your own service   | you                                    |

Cloud sandboxes win on convenience and on scale, and if your workload belongs
in a data centre they are the better tool. RunAnywhere is for the case they do
not serve: an agent working on *your* checkout, on *your* machine, where
shipping the repo and its credentials to a third party is the thing you were
trying to avoid. Containers are the closest local comparison, but they ask you
to install and run a container stack first — which is exactly the step this
project exists to remove.

## FAQ

### Do I need Docker?

No — and you cannot substitute it. RunAnywhere brings its own isolation layer:
a Virtualization.framework VM on macOS, rootless kernel namespaces on Linux.
The only thing you install is the binary.

### How do I sandbox Claude Code?

Register the MCP server (`claude mcp add runanywhere -- runanywhere mcp`), then
add the [`use-runanywhere`
skill](.claude/skills/use-runanywhere/SKILL.md) so the agent reaches for the
sandbox on its own instead of waiting to be told. See [Quick
start](#quick-start).

### Can the sandbox reach the internet?

Only where you allowed it. Egress is denied by default; a human grants
specific hosts, or `--registries` to grant that runtime's package registries
(pypi, npm, rubygems) and nothing else. See [docs/egress.md](docs/egress.md).

### Can the agent read the rest of my filesystem?

No. The sandbox sees one directory you approved, mounted at `/app`, plus its
own throwaway disk. A session that names no directory gets a private scratch
workspace that dies with it.

### Does my code leave my machine?

No. There is no cloud service, no telemetry, and no LLM call anywhere in
RunAnywhere — the agent reasons on its side of the boundary, and the sandbox
runs on yours.

### Is it safe to run code I have not read?

That is what it is built for, and the honest answer is "as safe as the
boundary you approved". The containment is deliberately legible rather than
absolute: [known gaps](CLAUDE.md) are written down, the macOS backend is a
full VM, and the Linux backend shares the host kernel. Read [platform
support](#platform-support) and decide with that in front of you.

### Does it work on Windows?

Not yet — it is the next backend, and the hardest place to keep the
"installs nothing" promise.

### What happens on the first run?

macOS downloads a ~600 MB Ubuntu cloud image once and caches it; Linux fetches
a ~30 MB base rootfs and prepares it inside a sandbox of its own. Run
`runanywhere selftest` to warm the cache and verify the whole path end to end.

## Development

```sh
./scripts/build.sh   # go build + codesign with the virtualization entitlement
go test ./... && go vet ./...
```

On macOS build with `scripts/build.sh`, not bare `go build` — that backend
needs the virtualization entitlement. On Linux `go build` is enough; the
sandbox needs no privilege at all. Tests and vet run anywhere (they use an
in-memory fake backend); anything touching a real sandbox needs
`./runanywhere selftest`, which exercises whichever backend the host has.
Debugging notes are in [docs/sandbox-vz.md](docs/sandbox-vz.md#debugging)
and [docs/sandbox-linuxns.md](docs/sandbox-linuxns.md).

Conventions: single static Go binary, stdlib-only unless a dependency is
boring and auditable, and containment beats convenience wherever the two pull
against each other — running unread code is the whole reason to reach for
this.

See [CLAUDE.md](CLAUDE.md) for the full project brief and current status, and
[docs/](docs/README.md) for per-package documentation.
