# internal/uiserver — the human's window

`runanywhere ui` serves a loopback-only HTTP server with an embedded
browser UI: every sandbox on the machine, each one's full approved policy,
lifecycle controls, policy editing through the `sandbox update` path, and
the approval queue an agent raises requests into. It is the one surface
whose user is the **human operator** — the CLI and MCP serve the agent.

No JS toolchain, no build step, deliberately: three hand-written files
(`assets/index.html`, `app.css`, `app.js`) embedded with `go:embed`. The
binary is the trust artifact — a bundler would put a `node_modules` tree in
the build path of a security tool whose pitch is "installs nothing", and a
reviewer would read minified output instead of the JS that ships. It also
costs the strict CSP (no `unsafe-inline`, no `unsafe-eval`).

## The route table (the idle-timer contract)

Every JSON response carries `"source": "disk"` or `"source": "daemon"`.
That field is the machine-readable form of the contract this table
documents: **the UI dials a session's socket only on explicit user
action.** Disk routes are answered from state files, the log file, and the
daemon's flock — `Info.Live` derives from the lock, so the disk-only path
is a genuinely live answer, not a stale one. A UI left open must be
invisible to every session's idle timer (`TestDiskRoutesNeverDial`,
`TestProbeIsTheOnlyRouteThatDials`).

| Route | Source | Backed by |
|---|---|---|
| `GET /api/meta` | disk | version, root, poll interval |
| `GET /api/sessions` | disk | `session.List` + `session.DiskBytes` |
| `GET /api/sessions/{name}` | disk | `session.InfoFor` |
| `GET /api/sessions/{name}/policy` | disk | pure `Spec` functions + `approval.Make` |
| `GET /api/sessions/{name}/logs?n=` | disk | `session.Logs`, clamped to 2000 lines / 256 KB |
| `GET /api/sessions/{name}/edit` | disk | current spec + picker vocabularies |
| `POST /api/sessions/{name}/preview` | disk | `DiffSpecs` / `RenderUpdate` / `UpdateDigest`; boots nothing |
| `GET /api/events` | disk | SSE: shared poller over `session.List`, broadcast on change only |
| `GET /api/jobs/{id}` | daemon | job status |
| `GET /api/approvals` | disk | `queue.List` + the decision nonce |
| `POST /api/approvals/{id}/decision` | disk | `queue.Decide` |
| `POST /api/sessions/{name}/probe` | daemon | `Ping` + `ListProcesses` — the one read that dials |
| `POST /api/sessions/{name}/pause` | daemon | `session.Pause`, as a job |
| `POST /api/sessions/{name}/resume` | daemon | `session.Resume`, as a job |
| `POST /api/sessions/{name}/stop` | daemon | `session.Stop`, as a job |
| `POST /api/sessions/{name}/destroy` | daemon | `session.Destroy`, as a job, behind the confirm gate |
| `POST /api/sessions/{name}/update` | daemon | `session.Update`, as a job, digest recomputed server-side |

There is deliberately no exec route, no file read/write/browse, and no
"start a session" — enforced by the `sessions` seam's method set (`ops.go`)
and pinned by `TestNoExecOrFileRoutes`, which compares the registered
routes against a literal list. `probe` is a POST by design: it contacts the
box, so a link preview, prefetch, or a rebound page's `<img>` must not be
able to trigger it.

Lifecycle verbs run as **jobs**: the POST returns `202 {"job_id"}` and the
work continues on a server-side context the browser tab cannot cancel. One
job per session; a second request gets `409` with the existing job's id. A
blocked pause publishes a growing clock into the job so the user sees a
waiting state, never a frozen button.

Live updates are SSE from one shared poller (default 1s, floor 250ms) that
hashes `session.List` output and broadcasts **only on change**; DiskBytes
is sampled every tenth tick. Not fsnotify, deliberately: a non-trivial
dependency, temp+rename writes are exactly what naive watchers miss, and it
could not replace the poll anyway — liveness is a flock probe and a dying
daemon touches no file.

## Threat model

A loopback listener that can destroy a VM is a remote-destroy button if any
of this is wrong. **Loopback is not a permission boundary**: every uid on
the machine can connect, and TCP has no peer-credential check. The bearer
token is the only boundary.

- **Token**: 32 bytes of `crypto/rand`, compared in constant time, stored
  at `<root>/.ui-token` mode 0600 (temp-then-rename, removed on every exit
  path). It is a **file, not a directory** — `session.List` would render a
  directory as a phantom dead session. It travels only in the
  `X-RunAnywhere-Token` header, never in a URL; the SSE stream is consumed
  with `fetch` + a reader because `EventSource` cannot set headers.
- **Bootstrap**: the printed URL carries a second 32-byte value, single-use
  with a 2-minute expiry; the page moves the real token into
  `sessionStorage` and `history.replaceState`s the spent code away. No
  browser auto-launch — `open`/`xdg-open` would put the URL in another
  process's argv, world-readable on Linux.
- **DNS rebinding**: strict `Host` check before routing — exactly
  `127.0.0.1:<port>`. Not `localhost` (a poisoned hosts file resolves it
  anywhere), not `[::1]` (never bound).
- **CSRF**: every mutating route needs all of: POST (OPTIONS rejected
  outright, so a preflight can never succeed), `Content-Type:
  application/json` exactly, the token header, and an `Origin` of exactly
  `http://127.0.0.1:<port>`. No `Access-Control-*` header ever, no
  `Set-Cookie` ever (cookies ignore ports and are sent automatically —
  that *is* CSRF).
- **Uniform rejection**: every pre-handler failure is a byte-identical
  empty 404, token checked before existence, so a scanner cannot map the
  surface or enumerate session names.
- **XSS**: `innerHTML` is banned (grep-enforced); DOM built with
  `createElement`/`textContent` only. CSP `default-src 'none'` plus
  nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and
  `Cache-Control: no-store` on everything including assets.
- **Blast radius**: `New` refuses any non-loopback `--addr` before a
  listener exists; there is no `--host` flag; remote access is `ssh -L`.
  Foreground only, no daemon mode; idle-exit (default 60m) bounds how long
  the listener and token file exist.
- **DoS**: header/read timeouts, 16 KB header cap, 4 KB body cap, 8 SSE
  subscribers.

## What cannot be defended

1. **Code running as your uid** can read the token file, or just run the
   CLI. The UI grants same-uid code no privilege it did not already have.
   This is the honest headline, and it is also the answer to "can an agent
   curl the update endpoint" — yes, and it can equally run `sandbox update`
   directly.
2. A **browser extension** with `http://127.0.0.1/*` permission can read
   the token out of `sessionStorage`. No HTTP server can prevent this.
3. **Root** owns the machine. Out of scope.
4. The bootstrap URL in **terminal scrollback** — bounded to a spent value,
   not eliminated.
5. **Session logs are exec transcripts.** A token holder sees anything the
   guest printed. Not new, but the UI widens who trips over it.

## Editing (M4)

The GUI is `sandbox update`'s best surface: `DiffSpecs` renders as a
reviewable diff with widening rows called out and counted, and
`RenderUpdate` — shown verbatim — states what a terminal wall of text
buries: the disk carries old state into the new policy, dropped packages
stay installed, autostarted processes run under the new policy on the
restart. The composer and approver being the same surface is legitimate
here because the human is the composer; the ceremony is still never
skipped: the server **recomputes** `UpdateDigest` from the submitted spec
and refuses a mismatch — a digest is a check, never an input to trust.
`checkUpdatable`'s refusals (dropping `--persist`) surface as a disabled
control with its reason, before a summary is ever rendered. Submitted
drafts have empty collections normalised to nil (`normalizeSpec`) — the
digest is JSON, and `[]` is not `null`.

## The approval pane (M5)

See `docs/approval.md` for the queue itself. The pane's rendering rules:
never HTML or markdown, no link auto-detection; the UI supplies every label
and the record supplies only values; truncation is UI chrome (`+N more`),
never an ellipsis a crafted value could forge; `xn--` hostnames get a
badge; Approve is disabled until the summary has been scrolled to the end;
Deny is default-focused and Enter never approves; no countdown sits next to
Approve; provenance is labelled **self-reported**. The decision route
additionally requires a per-page nonce held only in server memory, because
RunAnywhere forwards guest ports to localhost — sandboxed code can serve a
page in the user's browser, and that page must not be one blind POST away
from clicking Approve.
