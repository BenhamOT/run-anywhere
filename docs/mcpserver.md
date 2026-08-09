# internal/mcpserver — the sandbox surface over MCP

Serves sandbox sessions to any Model Context Protocol client (Claude
Desktop, Claude Code, editors) over the stdio transport:
`runanywhere mcp`, registered as `{"command": "runanywhere", "args":
["mcp"]}`. Deliberately a thin shim over `internal/session` — the hard
parts (daemon, lifecycle, policy) live there, protocol-agnostic.

## Tools

| Tool | Maps to |
| --- | --- |
| `preflight` | `Spec.Render()` + `Spec.Digest()` + this machine's `approval_mode` — no side effects |
| `request_approval` | `queue.Request` — file the policy in the human's RunAnywhere window; returns an id immediately |
| `approval_status` | `queue.Get` — the decision so far; never blocks (no wait parameter, deliberately: this server dispatches synchronously, and a blocking wait would stall every other tool while the human decides) |
| `sandbox_start` | `session.ResolveSecrets`, `session.Start` — which holds the digest gate (waived for zero-grant) and, under `approval.require_gui`, consumes the queue record |
| `preflight_update` | `Spec.RenderUpdate()` + `Spec.UpdateDigest()` for an existing box — no side effects |
| `sandbox_update` | transition-digest check (never waived), `session.Update` — re-approve a box's policy and restart it under it |
| `sandbox_exec` | `session.Exec` with a timeout and a 64 KB output tail |
| `start_process` | `session.StartProcess` — a named long-running process (dev server, worker) |
| `stop_process` | `session.StopProcess` — the off switch; the record survives |
| `restart_process` | `session.RestartProcess` — take it down and back up, so changed code takes effect |
| `edit_process` | `session.EditProcess` — change its command, ready port or autostart without touching what runs |
| `list_processes` | `session.ListProcesses` — state probed from inside the guest |
| `process_logs` | `session.ProcessLogs` — one process's own output |
| `install_packages` | `session.Install` — the runtime's package manager, refused by the daemon unless the session was approved with registries |
| `sandbox_write_file` | `session.WriteFile` — workspace-relative, base64 for binary |
| `sandbox_read_file` | `session.ReadFile` — binary comes back base64-marked |
| `sandbox_list_files` | `session.ListFiles` — one directory, non-recursive |
| `sandbox_logs` | `session.Logs` |
| `sandbox_list` | `session.List` |
| `sandbox_pause` | `session.Pause` — suspend the guest, nothing lost |
| `sandbox_resume` | `session.Resume` — unpause, or boot a stopped `persist` environment and re-attach its disk |
| `sandbox_stop` | `session.Stop` — removes an ephemeral session, parks a `persist` one |
| `sandbox_destroy` | `session.Destroy` — the only thing that deletes a durable environment |
| `execute_code` | the composed interpreter shape (below) |

The approval contract is identical to the CLI's because it is the same
code: the digest gate lives in `session.Start` (one gate, one place; this
server keeps only its own wording, by matching `session.ErrNeedsApproval`).
`preflight` returns the human-readable summary, the digest, and
`approval_mode` — `digest` (show the summary, get a yes, pass the digest)
or `gui` (this machine's config.json sets `approval.require_gui`: raise
`request_approval`, poll `approval_status`, and the eventual start consumes
the single-use queue record; see `docs/approval.md`). `sandbox_start`
refuses any digest that doesn't match the policy it was given — or, absent
a digest, any policy that isn't zero-grant. A model cannot skip the human:
inventing a digest fails closed, and the only approval-free start is a
spec granting nothing (no repo dir, no network, no registries, no
packages, no secrets, no capabilities, no forwarded ports, and nothing
kept after it stops — `Spec.ZeroGrant()`).

`sandbox_resume` is the one lifecycle tool that takes no policy
arguments, and it needs no digest: it re-uses the spec the environment
already recorded, so there is nothing new for a human to approve. The
gate it does keep is on `sandbox_start` — a durable environment's disk is
bound to the digest that created it, so starting the same name under a
different policy is refused with an error naming `sandbox_resume`,
`sandbox_update` and `sandbox_destroy` rather than silently re-attaching.

`preflight_update` / `sandbox_update` are that refusal's legitimate door,
and the pair works like `preflight` / `sandbox_start` with three
differences. **Only the fields actually sent change** — JSON has the flag
package's problem, where an absent field and a zero value decode alike, so
presence is read from the raw object (`plannedUpdate`); an edit that reset
unmentioned grants would revoke by omission, which is the one change an
approval screen cannot show. **The digest covers the transition**, not the
destination policy: `UpdateDigest` folds in the session name and the
policy being moved from, so an approval cannot be replayed against another
box or against one that has since moved. And **approval is never waived** —
not for an update that only takes reach away, and not for a zero-grant
session, because the box being restarted carries everything written under
the old policy into the new one. The tool description says what the summary
spells out: a persistent environment keeps its disk and its processes
(autostart ones come back under the new policy), while a session with no
disk is rebuilt with its `/app` files intact.

Dependencies follow the same contract: the `packages` field of
`preflight`/`sandbox_start` is how a model proposes packages — they
appear in the summary and the digest, and are installed at boot by
`internal/toolchain`'s package-manager mapping. `install_packages`
covers mid-session installs and only works when the approved policy
already allows registries. `repo_dir` accepts a github.com URL as well
as a local path; URLs are fetched (tarball, no git — `internal/fetch`)
into the local source cache and the spec records the resolved dir.

The `capabilities` field grants an agent running *inside* the box a named
bundle of scoped egress + secrets (`internal/capability`, e.g.
`email-gmail`, `llm-anthropic`) — each rides the summary and the digest
like any other grant. This is the "agent in a box" surface: RunAnywhere
confines the box; the operator's own agent code does the reasoning inside
it. `persist` is what makes such a box durable:
the environment keeps its disk across stops so an agent lives in it for
weeks rather than rebuilding it per task. It is a grant too — a VM left
on the operator's machine — so it rides the summary and the digest, and
keeps `execute_code` out of durable environments by construction.

## Processes vs execs

`sandbox_exec` runs a command and waits for it to end; `start_process` is
for the thing that is *supposed* to keep running. The tool descriptions
say so explicitly, because the alternative an agent reaches for by habit —
`nohup … &` inside an exec — is the shape that has no status, no log of
its own, no stop, and nothing that brings it back after a resume. The
process tools grant nothing: a managed process runs under the policy the
human already approved, so they need no digest and never enter one. The
exception the descriptions call out is `autostart`, which the model is
told to ask about first: it means that command runs unattended on every
boot of a persistent environment. It decodes into a `*bool` rather than a
`bool` so that an omitted field means "no opinion": a model restarting a
recorded process by name sends no `autostart`, and that must keep the
setting a human approved rather than silently clearing it. `false` clears
it on purpose.

Arming `autostart` on a **persistent** environment additionally requires
`confirm_autostart`, and the daemon is what enforces it — not this server —
so no client can be the weak one. It stands for a human's yes, and its
description says never to set it on the model's own initiative. Nothing
else about a process needs it: not disarming, and not any process on a
session that keeps no disk, which has no next boot to replay onto.

`edit_process` and `restart_process` are the two halves of changing what a
box is running. An edit is the record — and it is the only way to change a
process that is currently up, since `start_process` refuses that (two
copies of a server is not what anyone meant); the reply says whether
something is still running the old command. A restart is the apply step,
and the answer to the failure agents hit constantly: a file written with
`sandbox_write_file`, or a package added with `install_packages`, is
invisible to a server that started before it.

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
against one session are not safely concurrent anyway (the daemon's
`execQueue` is the real serializer, and it now tells a waiting caller what
it is queued behind instead of hanging silently).

Secret values never travel over MCP: `sandbox_start` takes secret
*names* and resolves values from the OS keychain / server environment on
the operator's machine.

## Logging

`New(version, logw)` takes a log writer; the server logs every request
(method, id), every tool call (name, arguments truncated to 2 KB,
duration, outcome, result size), and stream open/close. `runanywhere
mcp` points it at stderr by default — MCP clients capture stderr as
server logs — or at a file with `--log-file PATH` for a durable audit
trail of what an agent did to the sandbox surface. Stdout is the
protocol channel and never carries log output. Tool arguments are safe
to log because secret values never travel in them (only names do).
