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

There is no exec route, no file read, write, or browse route, and no
"start a session" route. This is intentional. The method set of the
`sessions` seam (`ops.go`) enforces it, and `TestNoExecOrFileRoutes`
locks it: the test compares the registered routes against a literal list.
`probe` is a POST by design. It contacts the box, so a link preview, a
prefetch, or an `<img>` on a rebound page must not be able to start it.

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
   `sandbox update` directly.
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
