# Internal package docs

One file per package under `internal/`, describing what the package does,
its public surface, and the invariants it upholds.

RunAnywhere's purpose is giving AI agents a safe local sandbox to execute
code in. The agent surface:

| Package | Role |
| --- | --- |
| [session](session.md) | Persistent sandbox sessions: spec + approval digest, daemon, socket protocol, file transfer, package installs, lifecycle |
| [mcpserver](mcpserver.md) | The session surface over MCP (stdio) for any MCP client, plus `execute_code` and request/tool-call logging |

What sessions are built from:

| Package | Role |
| --- | --- |
| [fetch](fetch.md) | GitHub URL → local repo dir (tarball, no git) |
| [toolchain](toolchain.md) | Runtime provisioning (python3, node, go, rust, ruby, bash, python+uv) and package-manager installs |
| [secrets](secrets.md) | Per-app secret storage in the OS keychain |
| [sandbox](sandbox.md) | The isolation-backend interface every platform implements |
| [sandbox/vz](sandbox-vz.md) | The macOS backend: a Linux VM on Virtualization.framework |
| [sandbox/sandboxtest](sandbox-sandboxtest.md) | In-memory fake backend for tests |

`cmd/runanywhere` wires these together; it holds only CLI concerns
(argument parsing, prompts, exit codes).
