# Internal package documents

This directory contains one file for each package in `internal/`. Each
file tells you what the package does, shows its public surface, and lists
the invariants that the package keeps.

The purpose of RunAnywhere is to give AI agents a safe local sandbox for
code execution. Most packages serve the agent. One package serves the
human who approves what the agent runs.

These packages make the agent surface:

| Package | Role |
| --- | --- |
| [session](session.md) | Persistent sandbox sessions: the spec and the approval digest, the daemon, the socket protocol, file transfer, package installs, the lifecycle, and durable environments |
| [mcpserver](mcpserver.md) | The session surface over MCP (stdio) for each MCP client, plus `execute_code` and the log of requests and tool calls |

This package makes the human surface:

| Package | Role |
| --- | --- |
| [uiserver](uiserver.md) | `runanywhere ui`: a web UI on the loopback interface only. It shows each sandbox, its approved policy, the lifecycle controls, the policy editor, and the approval queue. It can see and stop boxes. It cannot run commands in them |
| [approval](approval.md) | The preflight and update render functions that the CLI, MCP, and UI share, plus the approval queue (`approval/queue`) and the optional GUI-approval gate |

These packages are the parts that make a session:

| Package | Role |
| --- | --- |
| [fetch](fetch.md) | Changes a GitHub URL into a local repo directory (tarball download, no git) |
| [toolchain](toolchain.md) | Provisions the runtimes (python3, node, go, rust, ruby, bash, python+uv) and makes the package-manager install commands |
| [capability](capability.md) | Named agent capabilities (email-gmail, llm-anthropic): the scoped egress hosts and the secret names that an agent-in-a-box gets |
| [egress](egress.md) | The egress policy language (hostname patterns, match rules, merge rules) and the host tables for registries and provisioning |
| [secrets](secrets.md) | Secret storage in the OS keychain, with one scope for each app |
| [sandbox](sandbox.md) | The isolation-backend interface that each platform implements |
| [sandbox/vz](sandbox-vz.md) | The macOS backend: a Linux VM on Virtualization.framework |
| [sandbox/linuxns](sandbox-linuxns.md) | The Linux backend: a rootless container of kernel namespaces. Egress goes through a host-side proxy that checks each hostname |
| [sandbox/sandboxtest](sandbox-sandboxtest.md) | A fake backend in memory, for tests |

`cmd/runanywhere` connects these packages. It holds only the CLI
concerns: argument parsing, prompts, and exit codes.

Scenario-level integration tests live under `tests/integration/`: a
godog suite (`tests/integration/godog/`, run with
`go test -tags integration`, the suite for CI) and a Behave scaffold
(`tests/integration/behave/`), both on one shared feature file. The
README next to each suite says how to run it.

## Direction

See the build order and the known gaps in CLAUDE.md for the work that is
complete and the work that comes next. The work that comes after the
`internal/capability` slice is egress scope for each API and the
enforcement of capability scopes.
