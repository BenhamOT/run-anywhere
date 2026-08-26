# RunAnywhere — a local sandbox for AI coding agents

[![Release](https://img.shields.io/github/v/release/BenhamOT/run-anywhere?sort=semver)](https://github.com/BenhamOT/run-anywhere/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Go 1.25+](https://img.shields.io/badge/go-1.25%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Platform: macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)](#platform-support)

**Give an AI coding agent — [Claude Code](https://claude.com/claude-code),
Codex, Cursor, or an other MCP client — an ephemeral Linux sandbox on your
own machine, for code execution. The code does not run on your laptop.**
The network is denied by default. The sandbox has no host filesystem
access except one directory that a human approved. Secrets stay in the OS
keychain, with one scope for each checkout. You install one static Go
binary and nothing else: no Docker, no WSL2, no container runtime, no
cloud account.

AI assistants made it easy to produce code, but not easier to trust it.
There is now much more code worth a run than code worth a read first.
RunAnywhere is the local answer to that gap: a sandbox that an agent can
drive itself, where the one decision that matters — what the sandbox may
touch — stays with you.

- **You install only the binary** — no Docker Desktop, no WSL2, no
  hypervisor setup. RunAnywhere brings its own isolation layer.
- **Deny-by-default network egress** — the sandbox reaches only the hosts
  that a human granted. Package registries are a separate grant, not an
  open door.
- **Approval with a digest** — the agent proposes a policy, you read a
  plain summary of it, and nothing boots until you approve. No flag skips
  this.
- **Real isolation** — a Linux VM on Virtualization.framework on macOS;
  rootless kernel namespaces on Linux. [Details](#platform-support).
- **Runtimes on demand** — `python3`, `python+uv`, `node`, `go`, `rust`,
  `ruby`, `bash`, with `pip` / `npm` / `gem` installs behind the same
  approval.
- **Secrets from the OS keychain** — injected into the sandbox by name,
  never written to disk, argv, or MCP traffic.
- **Local and free** — Apache 2.0, no meter, no API key, no account. Your
  code and your credentials stay on the machine.

**Contents** — [Quick start](#quick-start) · [What the agent
gets](#what-the-agent-gets) · [Approval](#approval) · [CLI](#cli) ·
[Platform support](#platform-support) · [How it
compares](#how-it-compares) · [FAQ](#faq) · [Development](#development)

## Quick start

You need macOS on Apple Silicon or Intel, or Linux on x86-64 or arm64 —
see [platform support](#platform-support).

**1. Install** from the [releases
page](https://github.com/BenhamOT/run-anywhere/releases):

```sh
TAG=v0.1.0        # the tag from the releases page
ARCH=darwin_arm64 # darwin_amd64 on an Intel Mac; linux_amd64 or linux_arm64 on Linux
curl -fsSL -o runanywhere.tar.gz \
  "https://github.com/BenhamOT/run-anywhere/releases/download/${TAG}/runanywhere_${TAG}_${ARCH}.tar.gz"
tar -xzf runanywhere.tar.gz && sudo mv runanywhere /usr/local/bin/
```

If you download with a **browser**, you get a Gatekeeper quarantine,
until the releases carry a Developer ID signature. Remove it with
`xattr -d com.apple.quarantine runanywhere`. A build from source (Go
1.25+) also works: `./scripts/build.sh`.

**2. Give it to your agent** — register `runanywhere mcp` as a stdio
server in your MCP client:

```sh
claude mcp add runanywhere -- runanywhere mcp
```

**3. Ask the agent to run something.** Prompts like these send the work
to the MCP server, not to your shell:

> Use runanywhere to work out X in a Python sandbox.
>
> Boot a runanywhere sandbox on this repo with pytest installed, then run
> the test suite in it.
>
> Clone https://github.com/owner/repo into a runanywhere sandbox and see
> if it builds.
>
> Start the dev server in a runanywhere sandbox with port 8000 forwarded.

The first prompt is zero-grant and runs immediately. The other prompts
want a repo mount, packages, a network grant, or a forwarded port. For
those, the agent shows you a summary of exactly what the VM may touch,
and waits for your approval before anything boots. The first boot
downloads an Ubuntu base image of about 600 MB and keeps it in the cache.
`runanywhere selftest` fills that cache and checks the full path from end
to end.

To make an agent use the sandbox *without a request from you*, copy the
[`use-runanywhere` skill](.claude/skills/use-runanywhere/SKILL.md) into
the `.claude/skills/` directory of your project (or into
`~/.claude/skills/`). The skill tells the agent when to use the sandbox
and how to drive the approval flow.

## What the agent gets

After you register the server, the agent has an MCP server whose tools
write and run code inside the local VM. It can run one-shot snippets in a
throwaway zero-grant box (`execute_code`). Or it can use a session that
lives longer: it can exec in it, install packages into it, read and write
files in it, and run a dev server inside it — on a local repo, a fetched
GitHub URL, or a private scratch workspace. Runtimes (`python3`,
`python+uv`, `node`, `go`, `rust`, `ruby`, `bash`) are provisioned on
demand. Egress stays deny-by-default unless a human granted hosts or a
capability. A session started with persistence becomes a durable
environment that the agent can resume later, without a rebuild.

The tools are listed in [docs/mcpserver.md](docs/mcpserver.md). Each
request and tool call goes to a log on stderr, or to `runanywhere mcp
--log-file PATH` for a durable audit record.

## Approval

**You decide what the VM can reach.** The agent proposes the policy — a
host directory, egress hosts, packages, capabilities, secrets, forwarded
ports, a disk that outlives the session — and `preflight` shows it to you
as a readable summary plus a digest. Nothing boots until you approve.
`--approved=<digest>` refuses if the policy changed after you read it. No
command can make the policy wider afterwards. A session that asks for
nothing skips the prompt, and there is no other flag that skips it.

## CLI

The same binary is a normal command-line tool. `runanywhere sandbox help`
is the full reference.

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

Secrets go in the keychain. The command reads the value from stdin, so no
value reaches argv or the shell history. The session injects them by name
(`--secret NAME`):

```sh
printf %s "$TOKEN" | runanywhere secret set --repo ./repo MY_TOKEN
```

`runanywhere ui` is the human's window: a web UI on the loopback
interface only. It lists each sandbox on the machine, shows the full
approved policy of each one, controls the lifecycle, edits policies
through the same re-approval path as `sandbox update`, and holds the
approval queue that agents put requests into. It also composes a new
sandbox: you declare the policy in a form, read the exact summary that
the session will enforce, and approve it — the same ceremony as the
terminal, with the same digest. It cannot run commands in a box or touch
its files. It prints a single-use link. After that first click, a bearer token
authenticates each request, and the token is never in a URL. The server
serves 127.0.0.1 only — reach it from an other machine with `ssh -L`.

## Platform support

Both backends give the same session surface, the same approval flow, and
the same Ubuntu 24.04 environment inside. They differ in what does the
containment.

- **macOS** — a real Linux VM on Virtualization.framework (Ubuntu cloud
  image, APFS-cloned disks, cloud-init, virtio-fs mounts, exec and port
  forwarding over SSH, deny-by-default nftables egress inside the guest).
- **Linux** — a rootless container of kernel namespaces: user, mount,
  pid, net, ipc, and uts. Your account maps to uid 0 inside, and the root
  is an overlay of a shared Ubuntu base image. The network namespace is
  empty — no interface, no route, no resolver. The only way out is a
  proxy. The proxy checks each connection against the approved allowlist
  **by hostname**, on your side of the boundary.

  You still install nothing: no Docker, no runtime, not even a setuid
  helper program. The kernel does need unprivileged user namespaces
  (Ubuntu 24.04+ has an AppArmor policy that blocks them — RunAnywhere
  tells you and names the sysctl) and unprivileged overlayfs, which means
  Linux 5.11 or newer.
- **Windows** — planned next, and the hardest place to keep the "installs
  nothing" promise.

The Linux boundary is namespaces, not a VM, so the sandbox shares the
kernel with the host. That is a weaker wall than the one on macOS, and
the strongest one available without a request that you install a
hypervisor. Its egress control is the stricter of the two.

## How it compares

|                    | RunAnywhere                              | Cloud sandboxes (E2B, Daytona, Modal)   | Docker / devcontainers                 |
| ------------------ | ---------------------------------------- | --------------------------------------- | -------------------------------------- |
| Where code runs    | your machine                             | someone else's                          | your machine                           |
| To install first   | one static binary                        | nothing — but an account and an API key | a container runtime                    |
| Cost               | free, no meter                           | billed per second of runtime            | free                                   |
| Network egress     | denied by default, human-approved hosts  | generally open                          | open unless you configure it           |
| Host filesystem    | one approved directory                   | n/a — nothing of yours is there         | whatever you bind-mount                |
| Secrets            | OS keychain, injected by name            | uploaded to the provider                | your problem                           |
| Driven by          | an agent over MCP, or you at a terminal  | an SDK, usually from your own service   | you                                    |

Cloud sandboxes win on convenience and on scale. If your workload belongs
in a data center, they are the better tool. RunAnywhere is for the case
that they do not serve: an agent that works on *your* checkout, on *your*
machine, where a transfer of the repo and its credentials to a third
party is the thing you tried to prevent. Containers are the closest local
comparison, but they ask you to install and run a container stack first —
which is exactly the step this project exists to remove.

## FAQ

### Do I need Docker?

No — and you cannot use it in place of the binary. RunAnywhere brings its
own isolation layer: a Virtualization.framework VM on macOS, rootless
kernel namespaces on Linux. The only thing you install is the binary.

### How do I sandbox Claude Code?

Register the MCP server (`claude mcp add runanywhere -- runanywhere
mcp`), then add the [`use-runanywhere`
skill](.claude/skills/use-runanywhere/SKILL.md), so the agent uses the
sandbox on its own and does not wait for an instruction. See [Quick
start](#quick-start).

### Can the sandbox reach the internet?

Only where you permitted it. Egress is denied by default. A human grants
specific hosts, or `--registries` to grant the package registries of that
runtime (pypi, npm, rubygems) and nothing else. See
[docs/egress.md](docs/egress.md).

### Can the agent read the rest of my filesystem?

No. The sandbox sees one directory that you approved, mounted at `/app`,
plus its own throwaway disk. A session that names no directory gets a
private scratch workspace that dies with it.

### Does my code leave my machine?

No. There is no cloud service, no telemetry, and no LLM call anywhere in
RunAnywhere. The agent does its reasoning on its side of the boundary,
and the sandbox runs on yours.

### Is it safe to run code that I have not read?

That is what it is built for, and the honest answer is "as safe as the
boundary you approved". The containment is legible, not absolute, and
this is intentional: the [known gaps](CLAUDE.md) are written down, the
macOS backend is a full VM, and the Linux backend shares the host kernel.
Read [platform support](#platform-support) and decide with that in front
of you.

### Does it work on Windows?

Not yet. It is the next backend, and the hardest place to keep the
"installs nothing" promise.

### What happens on the first run?

macOS downloads an Ubuntu cloud image of about 600 MB once and keeps it
in the cache. Linux downloads a base rootfs of about 30 MB and prepares
it inside a sandbox of its own. Run `runanywhere selftest` to fill the
cache and check the full path from end to end.

## Development

```sh
./scripts/build.sh   # go build + codesign with the virtualization entitlement
go test ./... && go vet ./...
```

On macOS, build with `scripts/build.sh`, not with bare `go build` — that
backend needs the virtualization entitlement. On Linux, `go build` is
sufficient; the sandbox needs no privilege at all. Tests and vet run on
each platform (they use a fake backend in memory). Everything that
touches a real sandbox needs `./runanywhere selftest`, which runs against
the backend that the host has. Debugging notes are in
[docs/sandbox-vz.md](docs/sandbox-vz.md#debugging) and
[docs/sandbox-linuxns.md](docs/sandbox-linuxns.md).

Conventions: one static Go binary; the standard library only, unless a
dependency is boring and auditable; and containment wins over convenience
in each conflict between the two — unread code is the whole reason to use
this tool.

See [CLAUDE.md](CLAUDE.md) for the full project brief and the current
status, and [docs/](docs/README.md) for the documentation of each
package.
