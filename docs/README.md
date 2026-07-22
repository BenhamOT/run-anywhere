# Internal package docs

One file per package under `internal/`, describing what the package does,
its public surface, and the invariants it upholds.

RunAnywhere's primary purpose is giving AI agents a safe local sandbox to
execute code in. Two packages serve that agent surface directly:

| Package | Role |
| --- | --- |
| [session](session.md) | Persistent sandbox sessions: daemon, socket protocol, file transfer, lifecycle |
| [mcpserver](mcpserver.md) | The session surface over MCP (stdio) for any MCP client, plus `execute_code` |

The `runanywhere run` flow — fetch a repo, approve it, build and serve it
— touches the rest in this order:

| Package | Role |
| --- | --- |
| [fetch](fetch.md) | GitHub URL → local repo dir (tarball, no git) |
| [manifest](manifest.md) | `runanywhere.md` → validated `Manifest` struct |
| [genmanifest](genmanifest.md) | Repo without a manifest → keyless drafting prompt for an external AI assistant |
| [plan](plan.md) | `Manifest` → deterministic execution `Plan` |
| [toolchain](toolchain.md) | Runtime requests (python3, node, python+uv) shared by plan and sessions |
| [preflight](preflight.md) | `Plan` → human-readable approval screen |
| [secrets](secrets.md) | Per-app secret storage in the OS keychain |
| [sandbox](sandbox.md) | The isolation-backend interface every platform implements |
| [sandbox/vz](sandbox-vz.md) | The macOS backend: a Linux VM on Virtualization.framework |
| [sandbox/sandboxtest](sandbox-sandboxtest.md) | In-memory fake backend for tests |
| [orchestrator](orchestrator.md) | Executes a `Plan` against any backend |

`cmd/runanywhere` wires these together; it holds only CLI concerns
(argument parsing, prompts, exit codes).
