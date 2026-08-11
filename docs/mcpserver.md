# internal/mcpserver — the sandbox surface over MCP

This package serves sandbox sessions to each Model Context Protocol
client (Claude Desktop, Claude Code, editors) over the stdio transport:
`runanywhere mcp`, registered as `{"command": "runanywhere", "args":
["mcp"]}`. It is a thin layer over `internal/session`, and this is
intentional — the hard parts (the daemon, the lifecycle, the policy) live
there, with no knowledge of the protocol.

## Tools

| Tool | Maps to |
| --- | --- |
| `preflight` | `Spec.Render()` + `Spec.Digest()` + the `approval_mode` of this machine — no side effects |
| `request_approval` | `queue.Request` — puts the policy in the human's RunAnywhere window; returns an id immediately |
| `approval_status` | `queue.Get` — the decision so far. It never blocks (there is no wait parameter, and this is intentional: this server dispatches one call at a time, and a call that waits would stop each other tool while the human decides) |
| `sandbox_start` | `session.ResolveSecrets`, `session.Start` — which holds the digest gate (not applied for zero-grant) and, under `approval.require_gui`, consumes the queue record |
| `preflight_update` | `Spec.RenderUpdate()` + `Spec.UpdateDigest()` for a box that exists — no side effects |
| `sandbox_update` | the transition-digest check (always applied), then `session.Update` — approve a new policy for a box and restart it under that policy |
| `sandbox_exec` | `session.Exec` with a timeout and a 64 KB output tail |
| `start_process` | `session.StartProcess` — a named process that runs for a long time (dev server, worker) |
| `stop_process` | `session.StopProcess` — the off switch; the record stays |
| `restart_process` | `session.RestartProcess` — stops it and starts it again, so changed code applies |
| `edit_process` | `session.EditProcess` — changes its command, ready port, or autostart, and does not touch what runs |
| `list_processes` | `session.ListProcesses` — the state comes from a probe inside the guest |
| `process_logs` | `session.ProcessLogs` — the output of one process |
| `install_packages` | `session.Install` — the package manager of the runtime; the daemon refuses it unless the session was approved with registries |
| `sandbox_write_file` | `session.WriteFile` — relative to the workspace, base64 for binary |
| `sandbox_read_file` | `session.ReadFile` — binary data comes back with a base64 mark |
| `sandbox_list_files` | `session.ListFiles` — one directory, not recursive |
| `sandbox_logs` | `session.Logs` |
| `sandbox_list` | `session.List` |
| `sandbox_pause` | `session.Pause` — stops the guest for a time; nothing is lost |
| `sandbox_resume` | `session.Resume` — continues a paused guest, or boots a stopped `persist` environment and attaches its disk again |
| `sandbox_stop` | `session.Stop` — removes an ephemeral session; parks a `persist` one |
| `sandbox_destroy` | `session.Destroy` — the only operation that deletes a durable environment |
| `execute_code` | the composed interpreter shape (see below) |

The approval contract is identical to the CLI's, because it is the same
code: the digest gate lives in `session.Start` (one gate, one place; this
server keeps only its own wording, through a match on
`session.ErrNeedsApproval`). `preflight` returns the human-readable
summary, the digest, and `approval_mode` — `digest` (show the summary,
get a yes, pass the digest) or `gui` (the config.json of this machine
sets `approval.require_gui`: send `request_approval`, poll
`approval_status`, and the start that follows consumes the single-use
queue record; see `docs/approval.md`). `sandbox_start` refuses a digest
that does not match the policy it was given. Without a digest, it refuses
each policy that is not zero-grant. A model cannot skip the human: an
invented digest fails closed, and the only start without approval is a
spec that grants nothing (no repo dir, no network, no registries, no
packages, no secrets, no capabilities, no forwarded ports, and nothing
kept after it stops — `Spec.ZeroGrant()`).

`sandbox_resume` is the one lifecycle tool that takes no policy
arguments, and it needs no digest: it uses the spec that the environment
already recorded, so there is nothing new for a human to approve. The
gate that stays is on `sandbox_start`: the disk of a durable environment
is bound to the digest that created it. Thus a start of the same name
under a different policy gets a refusal, with an error that names
`sandbox_resume`, `sandbox_update`, and `sandbox_destroy`. It does not
attach again without a message.

`preflight_update` / `sandbox_update` are the legitimate door through
that refusal. The pair operates like `preflight` / `sandbox_start`, with
three differences. **Only the fields that the caller sent change.** JSON
has the same problem as the flag package: an absent field and a zero
value decode the same, so the server reads presence from the raw object
(`plannedUpdate`). An edit that reset the fields not sent would remove
grants by omission, and an omission is the one change that an approval
screen cannot show. **The digest covers the transition**, not the
destination policy: `UpdateDigest` folds in the session name and the
policy that the box moves from. Thus an approval cannot be used again
against another box, or against a box that has moved since. And
**approval is always required** — also for an update that only removes
reach, and also for a zero-grant session, because the box that restarts
carries everything written under the old policy into the new one. The
tool description says what the summary makes explicit: a persistent
environment keeps its disk and its processes (autostart ones come back
under the new policy), while a session with no disk is built again with
its `/app` files kept.

Dependencies follow the same contract. The `packages` field of
`preflight`/`sandbox_start` is how a model proposes packages: they show
in the summary and the digest, and `internal/toolchain`'s package-manager
map installs them at boot. `install_packages` covers installs in the
middle of a session, and operates only when the approved policy already
permits registries. `repo_dir` accepts a github.com URL as well as a
local path. The server fetches URLs (tarball, no git — `internal/fetch`)
into the local source cache, and the spec records the resolved directory.

The `capabilities` field gives an agent that runs *inside* the box a
named set of scoped egress and secrets (`internal/capability`, for
example `email-gmail`, `llm-anthropic`). Each one goes on the summary and
into the digest, like each other grant. This is the "agent in a box"
surface: RunAnywhere contains the box, and the operator's own agent code
does the reasoning inside it. `persist` is what makes such a box durable:
the environment keeps its disk across stops, so an agent can live in it
for weeks and does not build it again for each task. It is a grant too —
a VM that stays on the operator's machine — so it goes on the summary and
into the digest, and it keeps `execute_code` out of durable environments
by construction.

## Processes and execs

`sandbox_exec` runs a command and waits for its end. `start_process` is
for the work that is *supposed* to continue. The tool descriptions say
this explicitly, because the shape that an agent uses by habit —
`nohup … &` inside an exec — has no status, no log of its own, no stop,
and nothing that brings it back after a resume. The process tools grant
nothing: a managed process runs under the policy that the human already
approved, so they need no digest and never enter one. The exception that
the descriptions name is `autostart`, and the model must ask about it
first: it means that the command runs with no person present, on each
boot of a persistent environment. It decodes into a `*bool`, not a
`bool`, so that an absent field means "no opinion": a model that restarts
a recorded process by name sends no `autostart`, and that must keep the
setting that a human approved, not clear it without a message. `false`
clears it, and that is intentional.

To turn `autostart` ON for a **persistent** environment also requires
`confirm_autostart`, and the daemon enforces it — not this server — so no
client can be the weak one. It stands for a human's yes, and its
description says: never set it on the model's own initiative. Nothing
else about a process needs it: not a switch to off, and not a process on
a session that keeps no disk, because that session has no next boot to
replay onto.

`edit_process` and `restart_process` are the two halves of a change to
what a box runs. An edit is the record — and it is the only way to change
a process that is up, because `start_process` refuses that (two copies of
a server is not what anyone wanted). The reply says if something still
runs the old command. A restart is the apply step, and the answer to the
failure that agents hit all the time: a file written with
`sandbox_write_file`, or a package added with `install_packages`, is
invisible to a server that started before it.

## execute_code

`execute_code(runtime, code)` is the code-interpreter shape that MCP
clients already know: start (or use again) the zero-grant session named
`exec-<runtime>`, write the snippet into its scratch workspace, run the
file runner of the runtime (`internal/toolchain`), and return the output
tail. The session is zero-grant, so no digest round trip is necessary.
The first call after a quiet period pays the VM boot. Later calls use the
session that runs, until its idle timeout. The granular session tools
stay available for coding agents that run longer loops or need approved
grants.

## Protocol layer

The protocol is hand-written JSON-RPC 2.0 with one message per line:
`initialize`, `ping`, `tools/list`, `tools/call`. The server ignores
notifications and answers unknown methods with -32601. A tools-only stdio
server needs nothing more, and a dependency is a bad trade in a binary
whose promise is auditability. Tool failures return as `isError` results
(the model can read them and react), not as protocol errors. The server
handles requests one at a time. Sandbox operations against one session
are not safe in parallel in any case (the daemon's `execQueue` is the
real serializer, and it now tells a caller in the queue what it waits
for, and does not hang without a message).

Secret values never travel over MCP: `sandbox_start` takes secret
*names*, and the server resolves the values from the OS keychain or the
server environment on the operator's machine.

## Logging

`New(version, logw)` takes a log writer. The server logs each request
(method, id), each tool call (name, arguments cut to 2 KB, duration,
result, result size), and each stream open and close. `runanywhere mcp`
points the log at stderr by default — MCP clients keep stderr as server
logs. With `--log-file PATH` the log goes to a file, as a durable audit
record of what an agent did to the sandbox surface. Stdout is the
protocol channel and never carries log output. Tool arguments are safe to
log, because secret values never travel in them (only names do).
