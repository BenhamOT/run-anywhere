# Internal package docs

One file per package under `internal/`, describing what the package does,
its public surface, and the invariants it upholds.

RunAnywhere's purpose is giving AI agents a safe local sandbox to execute
code in. Most packages serve the agent; one serves the human who approved
what the agent runs. The agent surface:

| Package | Role |
| --- | --- |
| [session](session.md) | Persistent sandbox sessions: spec + approval digest, daemon, socket protocol, file transfer, package installs, lifecycle, durable environments |
| [mcpserver](mcpserver.md) | The session surface over MCP (stdio) for any MCP client, plus `execute_code` and request/tool-call logging |

The human surface:

| Package | Role |
| --- | --- |
| [uiserver](uiserver.md) | `runanywhere ui`: a loopback-only web UI listing every sandbox, its approved policy, lifecycle controls, policy editing, and the approval queue — sees and stops boxes, never execs in them |
| [approval](approval.md) | The preflight/update rendering pair shared by CLI, MCP, and UI, plus the approval queue (`approval/queue`) and the opt-in GUI-approval gate |

What sessions are built from:

| Package | Role |
| --- | --- |
| [fetch](fetch.md) | GitHub URL → local repo dir (tarball, no git) |
| [toolchain](toolchain.md) | Runtime provisioning (python3, node, go, rust, ruby, bash, python+uv) and package-manager installs |
| [capability](capability.md) | Named agent capabilities (email-gmail, llm-anthropic): scoped egress + secrets an agent-in-a-box is granted |
| [egress](egress.md) | The egress policy language (hostname patterns, matching, merging) and the registry/provisioning host tables |
| [secrets](secrets.md) | Per-app secret storage in the OS keychain |
| [sandbox](sandbox.md) | The isolation-backend interface every platform implements |
| [sandbox/vz](sandbox-vz.md) | The macOS backend: a Linux VM on Virtualization.framework |
| [sandbox/linuxns](sandbox-linuxns.md) | The Linux backend: a rootless container of kernel namespaces, with egress through a host-side name-aware proxy |
| [sandbox/sandboxtest](sandbox-sandboxtest.md) | In-memory fake backend for tests |

`cmd/runanywhere` wires these together; it holds only CLI concerns
(argument parsing, prompts, exit codes).

## Direction

See CLAUDE.md's build order and known gaps for what is shipped and what is
next. The deeper work beyond the shipped `internal/capability` slice is
per-API egress scoping and capability scope enforcement.
