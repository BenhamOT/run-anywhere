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
| `sandbox_start` | digest check (waived for zero-grant), `session.ResolveSecrets`, `session.Start` |
| `sandbox_exec` | `session.Exec` with a timeout and a 64 KB output tail |
| `sandbox_write_file` | `session.WriteFile` — workspace-relative, base64 for binary |
| `sandbox_read_file` | `session.ReadFile` — binary comes back base64-marked |
| `sandbox_list_files` | `session.ListFiles` — one directory, non-recursive |
| `sandbox_logs` | `session.Logs` |
| `sandbox_list` | `session.List` |
| `sandbox_stop` | `session.Stop` |
| `execute_code` | the composed interpreter shape (below) |

The approval contract is identical to the CLI's and enforced
server-side: `preflight` returns the human-readable summary plus the
digest as a tool result (its description instructs the model to show the
summary verbatim and get explicit approval), and `sandbox_start` refuses
any digest that doesn't match the policy it was given — or, absent a
digest, any policy that isn't zero-grant. A model cannot skip the human:
inventing a digest fails closed, and the only approval-free start is a
spec granting nothing (no repo dir, no network, no registries, no
secrets, no forwarded ports — `Spec.ZeroGrant()`).

## execute_code

`execute_code(runtime, code)` is the code-interpreter shape MCP clients
already know how to use: start (or reuse) the zero-grant session named
`exec-<runtime>`, write the snippet into its scratch workspace, exec the
runtime's file runner (`internal/toolchain`), return the output tail.
Because the session is zero-grant, no digest round-trip is needed; the
first call in a while pays the VM boot, later calls reuse the running
session until its idle timeout. The granular session tools remain for
coding agents running longer loops or needing approved grants.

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
