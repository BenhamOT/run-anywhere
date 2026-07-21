# internal/mcpserver — the sandbox surface over MCP

Serves sandbox sessions to any Model Context Protocol client (Claude
Desktop, Claude Code, editors) over the stdio transport:
`runanywhere mcp`, registered as `{"command": "runanywhere", "args":
["mcp"]}`. Deliberately a thin shim over `internal/session` — the hard
parts (daemon, lifecycle, policy) live there, protocol-agnostic.

## Tools

| Tool | Maps to |
| --- | --- |
| `preflight` | `Spec.Render()` + `Spec.Digest()` — no side effects |
| `sandbox_start` | digest check, `session.ResolveSecrets`, `session.Start` |
| `sandbox_exec` | `session.Exec` with a timeout and a 64 KB output tail |
| `sandbox_logs` | `session.Logs` |
| `sandbox_list` | `session.List` |
| `sandbox_stop` | `session.Stop` |

The approval contract is identical to the CLI's and enforced
server-side: `preflight` returns the human-readable summary plus the
digest as a tool result (its description instructs the model to show the
summary verbatim and get explicit approval), and `sandbox_start` refuses
any digest that doesn't match the policy it was given. A model cannot
skip the human: inventing a digest fails closed.

## Protocol layer

Hand-rolled newline-delimited JSON-RPC 2.0 — `initialize`, `ping`,
`tools/list`, `tools/call`, notifications ignored, unknown methods
-32601. A tools-only stdio server needs nothing more, and a dependency
is a bad trade in a binary whose pitch is auditability. Tool failures
are returned as `isError` results (the model can read and react), not
protocol errors. Requests are handled sequentially; sandbox operations
against one session are not safely concurrent anyway (`execMu` in the
daemon is the real serializer).

Secret values never travel over MCP: `sandbox_start` takes secret
*names* and resolves values from the OS keychain / server environment on
the operator's machine.
