# Internal package docs

One file per package under `internal/`, describing what the package does,
its public surface, and the invariants it upholds.

RunAnywhere's purpose is giving AI agents a safe local sandbox to execute
code in. The agent surface:

| Package | Role |
| --- | --- |
| [session](session.md) | Persistent sandbox sessions: spec + approval digest, daemon, socket protocol, file transfer, package installs, lifecycle, durable environments |
| [mcpserver](mcpserver.md) | The session surface over MCP (stdio) for any MCP client, plus `execute_code` and request/tool-call logging |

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
| [sandbox/sandboxtest](sandbox-sandboxtest.md) | In-memory fake backend for tests |

`cmd/runanywhere` wires these together; it holds only CLI concerns
(argument parsing, prompts, exit codes).

## Direction

[pivot-foundations.md](pivot-foundations.md) — the roadmap for
capability-scoped agent environments ("Docker Desktop for agents"): the deeper
work (per-API egress scoping, persistence, scope enforcement, a control-plane
surface) beyond the shipped `internal/capability` slice.

## Known issues

[issue-detached-processes.md](issue-detached-processes.md) — a detached
process (notably anything under `uv run`) can leave an exec never
returning, wedging the session's `execMu` queue silently. Breaks the
"start the dev server, then test it" loop.
