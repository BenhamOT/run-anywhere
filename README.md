# RunAnywhere

**The sandbox your AI agent runs code in — locally, on your machine, with
nothing else on it touched.**

RunAnywhere gives a coding agent — Claude Code, Codex, any MCP client — an
ephemeral Linux VM on your own machine to execute code in: network denied by
default, no host filesystem access beyond a directory a human approved,
secrets scoped per-checkout in the OS keychain. One static binary, nothing
else to install — no Docker, no WSL2, no runtimes.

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

# Lifecycle: list reports status and why anything stopped
runanywhere sandbox list
runanywhere sandbox pause work   # also: resume, stop, destroy
```

Secrets go in the keychain, read from stdin so no value reaches argv or shell
history, and are injected by name (`--secret NAME`):

```sh
printf %s "$TOKEN" | runanywhere secret set --repo ./repo MY_TOKEN
```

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
