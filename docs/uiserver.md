# internal/uiserver — the human's window

`runanywhere ui` serves an HTTP server, on the loopback interface only,
with a browser UI included in the binary. The UI shows each sandbox on
the machine, the full approved policy of each one, the lifecycle
controls, policy edits through the `sandbox update` path, and the
approval queue that an agent puts requests into. This is the one surface
whose user is the **human operator**. The CLI and MCP serve the agent.

There is no JS toolchain and no build step, and this is intentional. The
UI is three hand-written files (`assets/index.html`, `app.css`,
`app.js`), included with `go:embed`. The binary is the trust artifact. A
bundler would put a `node_modules` tree in the build path of a security
tool whose promise is "installs nothing", and a reviewer would read
minified output instead of the JS that ships. A bundler would also cost
the strict CSP (no `unsafe-inline`, no `unsafe-eval`).

## The route table (the idle-timer contract)

Each JSON response carries `"source": "disk"` or `"source": "daemon"`.
That field is the machine-readable form of the contract that this table
records: **the UI dials the socket of a session only on an explicit user
action.** Disk routes get their answers from state files, the log file,
and the daemon's flock. `Info.Live` comes from the lock, so the disk-only
path gives a true live answer, not an old one. A UI that stays open must
be invisible to the idle timer of each session (`TestDiskRoutesNeverDial`,
`TestProbeIsTheOnlyRouteThatDials`).

| Route | Source | Backed by |
|---|---|---|
| `GET /api/meta` | disk | version, root, poll interval |
| `GET /api/sessions` | disk | `session.List` + `session.DiskBytes` |
| `GET /api/sessions/{name}` | disk | `session.InfoFor` |
| `GET /api/sessions/{name}/policy` | disk | pure `Spec` functions + `approval.Make` |
| `GET /api/sessions/{name}/logs?n=` | disk | `session.Logs`, with a limit of 2000 lines / 256 KB |
| `GET /api/sessions/{name}/edit` | disk | current spec + picker vocabularies |
| `POST /api/sessions/{name}/preview` | disk | `DiffSpecs` / `RenderUpdate` / `UpdateDigest`; boots nothing |
| `GET /api/new` | disk | composer vocabularies + a free name |
| `POST /api/new/preview` | disk | `approval.Make` — `Render` / `Digest` / `StartCommand`; boots nothing |
| `GET /api/events` | disk | SSE: one shared poller over `session.List`, broadcast on change only |
| `GET /api/jobs/{id}` | daemon | job status |
| `GET /api/approvals` | disk | `queue.List` + the decision nonce |
| `POST /api/approvals/{id}/decision` | disk | `queue.Decide` |
| `POST /api/sessions/{name}/probe` | daemon | `Ping` + `ListProcesses` — the one read that dials |
| `POST /api/sessions/{name}/pause` | daemon | `session.Pause`, as a job |
| `POST /api/sessions/{name}/resume` | daemon | `session.Resume`, as a job |
| `POST /api/sessions/{name}/stop` | daemon | `session.Stop`, as a job |
| `POST /api/sessions/{name}/destroy` | daemon | `session.Destroy`, as a job, behind the confirm gate |
| `POST /api/sessions/{name}/update` | daemon | `session.Update`, as a job; the server computes the digest again |
| `POST /api/sessions/{name}/assist` | daemon | the operator's Claude Code CLI + the MCP tools, as a job; a conversation id continues the last exchange |
| `POST /api/sessions/{name}/processes` | daemon | `session.StartProcess`, as a job |
| `POST /api/sessions/{name}/processes/{proc}/stop` | daemon | `session.StopProcess`, as a job |
| `POST /api/sessions/{name}/processes/{proc}/restart` | daemon | `session.RestartProcess`, as a job |
| `POST /api/new/create` | daemon | `session.Start`, as a job; the server computes the digest again; an optional first process starts after the boot via `session.StartProcess` |
| `POST /api/new/assist` | disk | the operator's Claude Code CLI with **no tools**, as a job; the draft is job data |

There is no exec route and no file read, write, or browse route. This is
intentional. The method set of the `sessions` seam (`ops.go`) enforces
it, and `TestNoExecOrFileRoutes` locks it: the test compares the
registered routes against a literal list. Two routes run the operator's
own Claude Code CLI, and neither adds exec to the seam: `assist` acts
through the MCP surface under the session's approved policy (see the
assist section below), and `new/assist` runs with no tools at all and
produces only a draft (see the composer section below). `probe` is
a POST by design. It contacts the box, so a link preview, a prefetch, or
an `<img>` on a rebound page must not be able to start it.

M8 added the one route this list used to refuse — a box that the window
itself boots. What made "no start route" correct was never the verb but
the composer: an approval screen that the same party composes and
approves is not an approval. In this window the composer is the human, so
the objection does not apply, and the same ceremony M4 keeps for editing
applies here too. See "Composing a new sandbox" below.

Lifecycle verbs run as **jobs**: the POST returns `202 {"job_id"}`, and
the work continues on a server-side context that the browser tab cannot
cancel. There is one job for each session. A second request gets `409`
with the id of the job that exists. A blocked pause writes a clock that
increases into the job, so the user sees a wait state, never a frozen
button.

Live updates are SSE from one shared poller (default 1 s, minimum
250 ms). The poller hashes the `session.List` output and broadcasts
**only on a change**. It samples DiskBytes on each tenth tick. It does
not use fsnotify, and this is intentional: fsnotify is a large
dependency, temp-then-rename writes are exactly what simple watchers
miss, and it could not replace the poll — liveness is a flock probe, and
a daemon that dies touches no file.

## Progressive disclosure — what may fold, and what may not

The pages hide secondary detail behind small toggle buttons, so the
common path costs fewer clicks and less reading. The rule that bounds
this is the ceremony rule:

- A summary that a human approves — the approval pane, the edit review,
  the create review — is **always fully on screen**, verbatim, behind
  the scroll-to-the-end gate. A folded ceremony is a summary nobody
  read, so nothing there may fold.
- Everything else may fold: the detail page's approved-summary bytes
  (the digest stays visible; the exact bytes are one click away,
  verbatim, and the approval already happened), the clone and terminal
  commands, Claude's draft explanation, and a boot or process job's
  transcript (folded to its newest line; an assist or compose run, or
  any failure, stays fully open, because there the transcript is the
  outcome).

The describe flow also lost a screen: a clean compose draft goes
straight to the review step — the browser posts the draft to
`/api/new/preview` itself, and the unchanged review renders. "Back to
the form" keeps every field one click away, a draft with warnings still
lands in the form, and the ceremony did not move: the verbatim summary,
the scroll gate, and the server-recomputed digest decide everything.

## The request memory

`<root>/.ui-activity.jsonl` (a file, not a directory — the `.ui-token`
lesson) remembers what this window was asked to do and what came of it:
one JSON line per finished job (every verb, assist and compose
included) and per refused create/update request (a digest mismatch, a
validation failure, a taken name). Entries carry a time, the session,
the verb, an outcome (`ok`/`error`/`refused`), the error text the
operator saw, and the hint — never a transcript, never a policy
summary, never a secret value. The file is capped: past a size bound it
is compacted to its newest 200 entries, temp-then-rename.

What it is for: the assist prompt states the session's recent entries,
and the compose prompt states the machine-wide ones, labelled as
history and never as instructions — so Claude can troubleshoot "the
update failed yesterday" from the record instead of asking the operator
to reconstruct it. It survives a UI restart because the failure the
operator asks about usually happened before the current `runanywhere
ui` process started.

What it is NOT: an audit record or approval evidence — the approval
queue is that, and it deliberately lives outside the session root.
Writing the memory is best-effort: a full disk fails the verb with the
verb's own error, never with a bookkeeping error.

## Threat model

A loopback listener that can destroy a VM is a remote-destroy button if
any part of this is wrong. **Loopback is not a permission boundary**:
each uid on the machine can connect, and TCP has no check of the peer's
credentials. The bearer token is the only boundary.

- **Token**: 32 bytes from `crypto/rand`, compared in constant time,
  stored at `<root>/.ui-token` with mode 0600 (temp-then-rename, removed
  on each exit path). It is a **file, not a directory** — `session.List`
  would show a directory as a dead phantom session. The token travels
  only in the `X-RunAnywhere-Token` header, never in a URL. The client
  reads the SSE stream with `fetch` plus a reader, because `EventSource`
  cannot set headers.
- **Bootstrap**: the printed URL carries a second 32-byte value. It is
  single-use and expires in 2 minutes. The page moves the real token into
  `sessionStorage` and removes the spent code with `history.replaceState`.
  The server does not open a browser itself — `open`/`xdg-open` would put
  the URL in the argv of another process, which all users can read on
  Linux.
- **DNS rebinding**: a strict `Host` check before routing — exactly
  `127.0.0.1:<port>`. Not `localhost` (a poisoned hosts file can resolve
  it anywhere), not `[::1]` (never bound).
- **CSRF**: each route that changes state needs all of these: POST (the
  server rejects OPTIONS, so a preflight can never succeed),
  `Content-Type: application/json` exactly, the token header, and an
  `Origin` of exactly `http://127.0.0.1:<port>`. The server sends no
  `Access-Control-*` header and no `Set-Cookie`, ever. Cookies ignore
  ports and go out automatically — that *is* CSRF.
- **Uniform rejection**: each failure before a handler is an empty 404,
  identical byte for byte, with the token check before the existence
  check. Thus a scanner cannot map the surface or list session names.
- **XSS**: `innerHTML` is not permitted (a grep test enforces this). The
  code builds the DOM with `createElement`/`textContent` only. The CSP is
  `default-src 'none'`, plus nosniff, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on
  everything, assets included.
- **Blast radius**: `New` refuses an `--addr` that is not loopback,
  before a listener exists. There is no `--host` flag. Remote access is
  `ssh -L`. The server runs in the foreground only, with no daemon mode.
  The idle exit (default 60 m) limits how long the listener and the token
  file exist.
- **DoS**: header and read timeouts, a 16 KB header limit, a 4 KB body
  limit, and a maximum of 8 SSE subscribers.

## What cannot be defended

1. **Code that runs as your uid** can read the token file, or can run the
   CLI. The UI grants same-uid code no privilege that it did not already
   have. This is the honest headline. It is also the answer to "can an
   agent curl the update endpoint": yes, and it can also run
   `sandbox update` directly. The create route (M8) is the same answer:
   holding the token, a process can boot a box under a policy it wrote —
   which is exactly what `sandbox start --approved=<digest>` already does
   for it. What the window adds is the human's reading of the summary,
   never a permission.
2. A **browser extension** with the `http://127.0.0.1/*` permission can
   read the token out of `sessionStorage`. No HTTP server can prevent
   this.
3. **Root** owns the machine. Out of scope.
4. The bootstrap URL stays in the **terminal scrollback**. The risk is
   limited to a spent value, not removed.
5. **Session logs are exec transcripts.** A token holder sees everything
   that the guest printed. This is not new, but the UI makes the set of
   people who can find it larger.

## Editing (M4)

The GUI is the best surface for `sandbox update`. `DiffSpecs` renders as
a diff that a human can review, with the rows that widen the policy
marked and counted. `RenderUpdate` — shown exactly as rendered — states
what a wall of terminal text hides: the disk carries old state into the
new policy, dropped packages stay installed, and autostarted processes
run under the new policy on the restart. Here the composer and the
approver are the same surface, and that is correct, because the human is
the composer. The ceremony still always occurs: the server **computes
`UpdateDigest` again** from the submitted spec and refuses a mismatch. A
digest is a check, never an input to trust. The refusals of
`checkUpdatable` (for example, removal of `--persist`) show as a disabled
control with the reason, before the server renders a summary. The server
changes empty collections in submitted drafts to nil (`normalizeSpec`) —
the digest is JSON, and `[]` is not `null`.

The Approve button unlocks only after the operator scrolls the summary
to its end — the same gate as the approval pane and the create review.
The update route does not ask the operator to type the session name.
The transition digest already pins the box and the change (it covers the
session name, the from-digest, and the to-digest), so a typed name adds
no check that the digest does not make. The destroy route keeps its
typed name: a delete has no digest that can protect it.

## Composing a new sandbox (M8)

`GET /api/new` → `POST /api/new/preview` → `POST /api/new/create`: the
same three steps as the editor, and for the same reason. The window may
compose a policy because **the human is the composer** — they are typing
hosts into a form on their own machine, and the digest machinery exists
to protect them from an *agent's* proposals. This is the CLI's
interactive `sandbox start` (render the summary, ask y/N, start with the
spec's own digest) with a form in front of it.

The ceremony is what makes that legitimate, so all of it is kept:

- The summary is `Spec.Render()` **verbatim**, and the review step also
  shows the `sandbox start` command that boots the same policy from a
  terminal — so what the window did stays checkable outside it.
- The apply step echoes the digest the preview displayed. The server
  recomputes it from the spec it is about to boot and refuses a mismatch.
  A digest is a check, never an input to trust.
- Approve unlocks only once the summary has been scrolled to its end —
  the approval pane's rule, for the same reason. A zero-grant policy has
  no gate, because it has nothing to read.
- Every refusal happens before anything is rendered, on **both** routes:
  an invalid name, a wildcard host, an unknown runtime, a repo dir that
  does not exist, a name already on the machine. A summary shown for a
  start that cannot happen has already spent the human's attention.

The boot runs as a job (20 minutes — a first boot downloads the guest
image), and `session.Start`'s progress log is streamed into the job's
transcript, so a multi-minute boot shows its work instead of looking
hung. When it finishes the window opens the new box.

The form can also hold **one first process** (a name, a guest shell
command, an optional ready port). The create job starts it after the
boot, through `session.StartProcess` — the same call the Processes panel
makes one click later. A managed process is not a grant: it runs under
the policy the summary states, so it sits **next to** the ceremony and
never inside it — it is not in the summary, not in the digest, and the
review step shows it as its own labeled note. The apply step validates
it before anything boots, autostart is never sent, and a ready port the
policy does not forward gets the reachability note in the transcript
(see the Processes section).

Two deliberate limits:

- **No fetch.** A github.com URL is refused with its own message. The
  repo dir is a grant, so it rides the summary and the digest and must be
  a resolved path *before* the human reads it — which would put a network
  download inside a route the table above promises is disk-only. The CLI
  still fetches: `sandbox preflight <github-url>` prints the path it
  resolved to, which this form accepts.
- **No name reuse.** A name that already exists is refused. Re-attaching
  to a persistent environment is `resume`, and moving one onto a new
  policy is `update`; each has its own approval story, and neither is
  this one.

On a machine with `approval.require_gui` set, `session.Start` demands a
queue record for anything above zero-grant. This window is what that
setting asks for, so `diskOps.Create` files the record and decides it
from here, and the start spends it. One human action produces both
halves; what the record buys is that a GUI-composed start is as auditable
afterwards as an agent-raised one.

## The agent-led composer (M9)

The new-sandbox screen starts with a **describe pane** when the Claude
Code CLI is on PATH. The operator says what the sandbox is for, in words.
`POST /api/new/assist` runs the operator's own CLI as a job, and Claude
drafts a least-privilege policy. The manual form stays one click away,
and both paths end at the same preview and create routes.

Why this does not break "the human is the composer": the content of that
rule is that the composer and the approver must be **different parties**.
A summary that one party composes and approves is not an approval — true
of an agent that approves its own spec, and equally true of a rubber
stamp. On this path Claude composes and the human approves, which is the
same relation the MCP preflight flow has (the agent proposes, the human
reads the digest-pinned summary, `start` refuses on drift). What must
never appear is the opposite shape: a route through which a caller other
than the person at the window composes a policy that this surface then
approves without the ceremony.

So the ceremony is what carries the safety, and none of it changed:

- The draft is **data on the job record** (`result`, kind `spec_draft`).
  It prefills the form. The human can change each field, and nothing
  boots from a draft.
- The preview and create routes are untouched: `Spec.Render()` verbatim,
  the scroll-to-end gate, and a digest the server computes again from the
  spec it is about to boot.
- The compose run has **no capability surface**: the MCP config is empty
  under `--strict-mcp-config`, the built-in host tools are disallowed,
  and there is no `--allowedTools`. Text in, text out.
  `TestClaudeCLICompose` pins the flag shape.

The draft crosses from Claude to the server as one fenced `ra-spec`
block: `{"explanation": ..., "spec": {...}, "process": {...}}`. The
server decodes it strictly (an unknown field is a parse error), drops an
invalid name or an unknown runtime with a warning, and runs the result
through `Spec.Validate` — the same rules the preview enforces. Warnings
show next to the prefilled form. The compose job runs on a reserved key
(`"(new)"`, not a valid session name), so it can never take a real box's
job slot.

The `process` field is the draft's first managed process, and it is the
reason the prompt tells Claude to design the process **first**: the
process's needs — its packages, the hosts it calls, its port among the
forwarded ports — are what the policy must cover, and a policy drafted
without them is one edit ceremony away from a server nobody can reach. A
process the create step would refuse (no command, a bad name, a bad
port) is dropped with a warning; a process port the drafted policy does
not forward keeps the process and adds the warning. The draft's process
prefills the form's process fields, the human edits it like every other
field, and the create job starts it after the approved policy boots.

Honest limits: the compose run has no tools, so Claude has **not seen the
machine or the repository** — the draft reflects the description alone,
and the UI says so. And the description is the operator's words run
through the operator's own CLI: the server holds no key and calls no
model API, exactly as in the assist pane.

## Policy-change requests from an assist run

The assist prompt states the session's approved policy, so Claude plans
inside it. It also states the session's recent request memory (see "The
request memory" above), so Claude can troubleshoot what the operator
already tried; the compose prompt carries the machine-wide memory for
the same reason. When the policy blocks what the instructions need, Claude may
end its reply with one fenced `ra-policy-request` block: a reason plus
additive fields (`add_hosts`, `add_packages`, `add_registries`,
`add_forward_ports`, `add_secret_names`).

The server parses and validates the block (`parsePolicyChangeRequest`)
and puts the result on the job record as data (kind `policy_request`),
with a `merged` spec — the current policy plus the additions, computed
and validated server-side so the browser holds no merge logic. A request
that fails validation (a wildcard host, a bad package name, a request
that adds nothing) is dropped with its reason as a transcript line.

The browser renders the request as a card, with the approval pane's
render rules: labels from the UI, values from the record, no links, no
markdown, a punycode badge on `xn--` hostnames. The card has two
affordances:

- **Reject** discards the data. Nothing was applied, so there is nothing
  to undo.
- **Review in the policy editor** opens the M4 edit screen prefilled
  with `merged`. The unchanged ceremony decides everything: the diff
  with widening rows marked, `RenderUpdate` verbatim behind the
  scroll-to-the-end gate, and an `UpdateDigest` the server computes
  again. Approving restarts the box; the applied update clears the card.

Nothing on this path applies a policy. The request is the agent's words
in a structured shape, and the human's window is where they become — or
do not become — a grant. The assist tool allowlist did not change:
`sandbox_update` and `preflight_update` stay off the list, and
`TestAssistAllowlistIsMCPOnly` still pins it.

## Manual process control (M7)

The Processes panel is not only a display. The operator can, with no
agent in the loop:

- Start a new managed process: a name, a guest shell command (run in
  `/app`), and an optional ready port.
- Start a recorded process by name — the on/off switch. The recorded
  command, ready port, and autostart setting come back unchanged.
- Stop one. Restart one (one op, the apply step after a change).

Each verb is a POST behind the CSRF gate, runs as a job (one per
session), and fires only on an explicit click. A managed process is not
a grant: it runs the commands that an exec could already run under the
session's approved policy, and the daemon enforces that policy — not
this server. When a verb does not apply ("already running", a stopped
box), the daemon's refusal shows in the job banner verbatim.

What this surface deliberately cannot do: **arm autostart**. The form
does not offer it, the handlers never send `ConfirmAutostart`, and a
start-by-name passes `Autostart` nil, so the recorded setting stays
what the human was asked about. `TestProcessStartCannotArmAutostart`
pins this — a crafted body with autostart fields changes nothing.

The bookkeeping that grew with it, all deliberate: the pinned route
list has the three patterns; the banned-words check has one
exact-pattern exemption (`…/{proc}/restart` carries "start"); and the
`sessions` seam has the three process methods — and still no Exec and
no file method.

**Reachability is a property of the approved policy, not of the
process.** The daemon forwards only the ports in the spec's
`forward_ports`, once, at boot. A process that listens on any other
guest port runs correctly and is reachable only inside the guest — the
browser on this machine cannot connect to it, and there is no error
anywhere that says why. The UI states this fact in each place the port
appears, before the failed connection instead of after it:

- The Breakdown panel shows each forwarded port with its **live host
  address** (`state.forwards`) as a link. The host side can differ from
  the guest port: when the guest port is busy on this machine at boot,
  the forward falls back to a free port.
- A recorded process whose ready port is forwarded shows the same link;
  one whose ready port is not forwarded says so, with the pointer to
  Edit policy (a forwarded port is a grant, so adding one is an update
  with its approval).
- The start-a-process form warns under the port field while the
  operator types, and the `process start` job writes the same note into
  its transcript — so an agent that drives the route sees it too.

## Ask Claude to start a process (M6)

The detail view has a pane where the operator describes a long-running
process in words, and Claude sets it up in the box. The design keeps
RunAnywhere keyless and LLM-free in itself:

- The server never calls a model API and holds no key. It runs the
  operator's own Claude Code CLI (`claude -p`, stream-json output) as a
  subprocess, under the same job model as the lifecycle verbs — one job
  for each session, a 15-minute timeout as the bound on a runaway run
  (the newer CLI has no `--max-turns`). The job streams a live
  transcript (`transcript` on `GET /api/jobs/{id}`, capped at 500
  lines), which the job banner renders with `textContent`, like every
  other untrusted string. No CLI on PATH means the pane says so and
  nothing else changes — `GET /api/meta` reports `assist.available`
  from a PATH lookup, disk only.
- Claude gets exactly one capability surface: the runanywhere MCP
  server (this same binary, `runanywhere mcp`), loaded with
  `--strict-mcp-config` so none of the operator's other MCP servers
  load, and with a fixed tool allowlist — process verbs, exec, and
  reads. The CLI's built-in host tools (Bash, Read, Write, …) are
  disallowed. The tools that compose or approve policy (`preflight`,
  `sandbox_start`, `sandbox_update`, `install_packages`,
  `request_approval`) are not on the list, and
  `TestAssistAllowlistIsMCPOnly` pins this.
- Nothing on this path can widen a policy. Each allowed tool acts
  through the daemon under the session's approved policy, exactly as an
  exec does. The human types the instructions, so the POST is an
  explicit user action — the same contract as each other daemon route.
- The prompt goes to the CLI on stdin, never argv: `/proc/*/cmdline` is
  world-readable on Linux. The CLI runs in a temp directory that is
  never the repo and never the session root, so it reads no CLAUDE.md
  and no project settings into the run. The MCP server gets
  `RUNANYWHERE_SESSION_ROOT` in its env, so it sees the same session
  root as the UI.

The pane is a **conversation**, not a single request. Each assist job's
record carries an outcome (kind `assist`) with a `conversation` id — the
CLI's own session id from its stream-json result event. The browser
sends that id back with the next message, and the server resumes the CLI
conversation (`--resume`), so the reply lands in a Claude that remembers
what it did and why. The mechanics, each deliberate:

- A conversation's runs share one working directory. The CLI stores its
  conversations keyed by the directory it ran in, so a resume must run
  where the first turn ran. The directory outlives the run; the runner
  keeps at most 8 conversations and removes the oldest, and a spent or
  unknown id is refused with words the pane can show.
- The CLI mints a fresh session id on every resume. The runner registers
  the new id, forgets the spent one, and the browser always sends back
  the latest.
- A conversation is pinned to its session: an id that belongs to another
  box is refused, so one box's context cannot ride into another.
- Each turn runs with the **same tool allowlist and the same
  disallowed built-ins** — the flags go on every invocation, so a
  resumed run has exactly the surface a fresh one has. A follow-up turn
  sends a short continuation prompt that restates the session name and
  the policy-request rule; the rest of the framing is already in the
  conversation.
- "New conversation" in the pane just drops the id — the next message
  starts fresh with the full framing.

Honest limits, stated plainly:

- The tool allowlist is legibility, not the boundary. `sandbox_exec`
  subsumes what `sandbox_write_file` does. The boundary is the
  session's approved policy.
- The MCP server cannot scope tools to one session. The prompt — not a
  mechanism — tells Claude to stay on the named session. A confused
  Claude could touch an other session, under that session's own
  approved policy.
- The CLI runs with the operator's Claude Code configuration and
  authentication, as the same uid. This grants same-uid code no
  privilege it did not already have (see "What cannot be defended").

## The approval pane (M5)

See `docs/approval.md` for the queue itself. The render rules of the
pane:

- Never HTML or markdown, and no automatic link detection. The UI
  supplies each label, and the record supplies only values.
- Truncation is UI chrome (`+N more`), never an ellipsis that a crafted
  value could copy.
- `xn--` hostnames get a badge.
- Approve stays off until the user has scrolled the summary to the end.
- Deny has the default focus, and Enter never approves.
- No countdown sits next to Approve.
- The provenance label is **self-reported**.

The decision route also requires a nonce for each page, held only in
server memory. RunAnywhere forwards guest ports to localhost, so
sandboxed code can serve a page in the user's browser. That page must not
be one blind POST away from a click on Approve.
