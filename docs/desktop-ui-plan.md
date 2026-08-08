# Plan: the desktop app (`runanywhere ui`)

Status: **planned, not built.** This is a design document, not a description of
existing code — unlike the rest of `docs/`, which documents packages that exist.
Delete it or fold it into `docs/uiserver.md` when the work lands.

Written 2026-08-06.

## Context

RunAnywhere has no human-facing surface. Everything — what boxes exist, what each
was approved to reach, why one stopped — is reachable only by reading CLI output
or asking an agent. `docs/README.md` already names "a control-plane surface" as
remaining work.

The gap matters most for the thing the product is actually selling. A human
approves a policy once, in a terminal or in an agent's chat window, and then has
no way to see what they granted, to a box that may live for weeks under
`--persist`. The approval screen is the product; today it is write-only.

**What this builds:** a `runanywhere ui` subcommand — a loopback HTTP server with
an embedded browser UI — that lists every sandbox on the machine, shows each one's
full approved policy, controls its lifecycle, edits its policy through the existing
`sandbox update` path, and displays approval requests an agent has raised so a
human can approve or deny them in a window the agent does not compose.

**Decisions taken (do not re-litigate):**

- Go binary + browser UI, `go:embed`, no JS toolchain. Keeps the
  single-static-binary rule and leaves `scripts/build.sh` and `release.yml`
  untouched.
- Access view = **static policy** (what a box *may* reach). Live connection logs
  and CPU/memory are explicitly out — see "Deliberately not in scope".
- Editing is in scope, via `session.Update`.
- Approval requests are **agent-initiated only**: the UI displays and decides,
  never composes.
- `d.touch()` moves out of `acceptLoop` so read-only ops stop resetting the idle
  timer.

## Prerequisite: land the in-flight work first

As of writing, `git status` shows 16 modified files plus untracked
`internal/session/update.go` and `update_test.go` — the `sandbox update` feature
(`session.Update`, `UpdateDigest`, `RenderUpdate`, `DiffSpecs`, `Widens`), the
`preflight_update`/`sandbox_update` MCP tools, and `restart_process`/`edit_process`.
CLAUDE.md's build-order list already documents it.

Milestones 4 and 5 depend on `session.Update`, `UpdateDigest` and `RenderUpdate`.
**Commit that work before starting M4.** M0–M3 do not depend on it.

---

## M0 — Prerequisites (separately reviewable, no UI code)

**0a. `session.ValidateName`.** Add to `../internal/session/session.go`; have
`Spec.Validate` call it so the name alphabet `^[a-z0-9][a-z0-9-]{0,40}$` exists
once. `validName` is unexported and `ValidateProcessName` names the wrong thing in
its errors, so the UI has no validator to call — and without one,
`POST /api/sessions/{name}/destroy` reaches `session.Destroy` →
`os.RemoveAll(filepath.Join(root, name))`. Go's `ServeMux` `{name}` wildcard
blocks a literal `/`, but `..` still resolves upward, and a router is the wrong
place for a filesystem guard.

**0b. Hoist the preflight pair into `internal/approval`.** Move `sessionPreflight`
/ `makeSessionPreflight` (`../cmd/runanywhere/sandboxcmd.go`, around lines 390 and
427) and the update equivalents out of package `main`:

```go
package approval

type Preflight struct {
    Spec         session.Spec `json:"spec"`
    Digest       string       `json:"digest"`
    ZeroGrant    bool         `json:"zero_grant"`
    Summary      string       `json:"summary"`
    StartCommand string       `json:"start_command"`
}
func Make(spec session.Spec) Preflight
func MakeUpdate(prev, next session.Spec, procs []session.ManagedProcess) UpdatePreflight
```

Not `internal/preflight` — CLAUDE.md records that name as deliberately removed on
2026-07-23, and resurrecting it makes `git log` lie. `TestStartCommandRoundTrip`
and `TestUpdateCommandRoundTrip` stay in `cmd/runanywhere` (they need `specFlags`
to parse the printed command back) and must pass **unchanged** — that is the proof
the hoist was mechanical.

**0c. The `touch()` refactor.** Delete `d.touch()` from `acceptLoop`
(`../internal/session/daemon.go:518`). Per-op calls already exist at 613, 697,
811, 889, 978. Replace with a **table** — classification as data in one place, not
`touch()` calls scattered across sixteen handlers, which is how one ends up on the
wrong side:

| Op | Activity? | Why |
|---|---|---|
| `exec`, `install` | yes | work |
| `write_file` | yes | work |
| `read_file`, `list_files` | **yes** | an agent reading results out of `/app` for 40 minutes is working; classifying these as idle shuts the box under it |
| `start_process`, `stop_process` | yes | work |
| `resume` | yes | someone just asked for the box back |
| `ping`, `list_processes`, `process_logs` | **no** | pure observation |
| `pause` | **no** | pausing and walking away should not keep it alive |

Only `ping`/`list_processes`/`process_logs`/`pause` change behaviour. The narrow
scope is deliberate: an MCP agent that keeps a box warm by polling `sandbox_list`
is unaffected (`sandbox_list` never dials a socket), and one polling
`list_processes` loses a keep-alive it was getting by accident — which is the bug
being fixed.

Tests: `TestOpActivityClassification` (table asserted against the dispatch),
`TestReadOnlyOpsDoNotResetIdle` (fake backend, `IdleSeconds: 1`, hammer `Ping` for
3s, assert `StopReason == StopIdle`), `TestExecResetsIdle` (converse),
`TestPauseDoesNotKeepASessionAlive`. `session.Ping` is the readiness wait in
`runTestDaemon` (`../internal/session/session_test.go`), so
`TestDaemonIdleTimeout`'s timing assumptions move — check it.

---

## M1 — Server skeleton and the security guard

`internal/uiserver` + `cmd/runanywhere/uicmd.go`. **Write the security tests before
any data route exists.** This is the milestone to get right; the rest is plumbing.

```go
type Options struct {
    Root     string        // "" = session.DefaultRoot()
    Addr     string        // "" = "127.0.0.1:0". Refused unless loopback.
    Poll     time.Duration // 0 = 1s, floor 250ms
    IdleExit time.Duration // 0 = 60m, <0 = never
}

func New(version string, logw io.Writer, opts Options) (*Server, error)
func (s *Server) Serve(ctx context.Context, w io.Writer) error
func (s *Server) Handler() http.Handler   // the whole surface incl. every check
func (s *Server) URL() string
```

`New` returns an error (unlike `mcpserver.New`) because it must fail closed on
`--addr 0.0.0.0`. `cmdUI` mirrors `cmdMCP`, including `--log-file` at `0o600`.

### Threat model

A loopback listener that can `destroy` a VM is a remote-destroy button if any of
this is wrong. Each mechanism has a named attacker.

**DNS rebinding** — the one that actually gets people. Any site the user browses
can re-resolve its own hostname to `127.0.0.1`; its JS then makes requests the
browser believes are same-origin, so `Origin` and `Sec-Fetch-*` are forgeable
there. Defence: a **strict `Host` allowlist** checked before routing — exactly
`127.0.0.1:<our port>`. Not `localhost` (resolvable by a poisoned hosts file, and
nothing needs it). Not `[::1]` (never bound).

**CSRF** — `evil.example` can fire a blind `no-cors` POST, and a blind write is
all a destroy needs. Four checks on every mutating route, all of them: `POST` only
(reject `OPTIONS` outright so a preflight can never succeed);
`Content-Type: application/json` exactly (the three CORS-simple types are the only
ones sendable without a preflight); `X-RunAnywhere-Token` header; `Origin` exactly
`http://127.0.0.1:<port>`. **No `Access-Control-*` header on any route, any
status, ever.**

**Other local uids** — say this plainly: **a TCP loopback listener is reachable by
every uid on the machine.** Loopback is not a permission boundary and there is no
peer-credential check for TCP. The bearer token is the only boundary: 32 bytes
from `crypto/rand`, compared with `subtle.ConstantTimeCompare`, stored at
`<root>/.ui-token` mode `0600`, temp-then-rename, removed on every exit path. It
must be a **file, not a directory** — `session.List` treats every directory under
root as a session claim and would render `ui/` as a session named "ui", reported
`dead`. Note session dirs are `0o755` (`../internal/session/launch.go`) so the
file's own mode does all the work; do not write a comment implying the directory
helps.

**URL leakage** — the token never appears in a URL. Two secrets: `token` (header
only) and `bootstrap` (32 bytes, in exactly one URL
`http://127.0.0.1:PORT/o/<bootstrap>`, **single use**, 2-minute expiry).
`GET /o/<bootstrap>` serves the shell with the token in a
`<script type="application/json">` blob (non-executable, so `script-src 'self'`
needs no nonce); `app.js` reads it, stores it in `sessionStorage`, and immediately
`history.replaceState` so the bootstrap value leaves the address bar and history
entry. What leaks in terminal scrollback is a spent value.

**SSE must not undo this.** `EventSource` cannot set headers, which is why people
put tokens in SSE query strings. Consume the stream with `fetch` +
`response.body.getReader()` and a ~30-line line splitter instead. Hand-parsing
`text/event-stream` is trivial; a token in a URL is not recoverable.

**No cookies.** Three disqualifying reasons: cookies ignore ports, so every other
localhost dev server receives our token and any of them can overwrite it; they are
sent automatically, which *is* CSRF; and `SameSite` behaves inconsistently on a
host with no registrable domain. Assert no `Set-Cookie` on any response.

**Uniform rejection** — every failure before the handler is byte-identical: `404`,
empty body, no `WWW-Authenticate`. Order: Host → method → (mutating: Origin,
Content-Type) → token → name validation → handler. **Token before existence**, so
a scanner cannot distinguish "bad token" from "no such session".

**XSS in our own page** — `RepoDir`, `SetEnv` values, `Render()` output, process
command lines and log tails are all attacker-influenced. `innerHTML` is banned;
DOM built with `createElement` + `textContent` only, enforced by a grep test over
`app.js`. CSP:
`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
— no `unsafe-inline`, no `unsafe-eval`, which is only possible because there is no
framework. Plus `nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store` on **everything**
including assets (they carry the token blob and policy data; nothing belongs in
the on-disk cache). Serve the three asset paths from a small hand-written handler,
not `http.FileServer`, which sets `Last-Modified` and does range and directory
handling we don't want.

**Blast radius** — `--addr` refuses anything but loopback at `New`, before a
listener exists; `0.0.0.0`, `:8080`, a LAN IP and a hostname are errors, not
warnings, and there must never be a `--host` flag. Remote access is `ssh -L`.
Never a daemon: foreground only, no launch agent, exits on Ctrl-C via the signal
context `main` already builds. Idle-exit default 60 minutes bounds how long a
listener and token file exist. **No browser auto-launch** — `open`/`xdg-open` puts
the bootstrap URL in another process's argv, and `/proc/*/cmdline` is
world-readable on Linux; CLAUDE.md bans secrets in argv. Print the URL.

**DoS** — `ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `IdleTimeout: 60s`,
`MaxHeaderBytes: 16<<10`, `WriteTimeout: 0` (or SSE dies). Bodies via
`http.MaxBytesReader(w, r.Body, 4<<10)`. SSE subscribers capped at 8.

### What cannot be defended — put this in `docs/uiserver.md` verbatim

1. **Code running as your uid** can read the token file, or just run the CLI. The
   UI grants same-uid code no privilege it did not already have. This is the
   honest headline, and it is also the answer to "can an agent curl the update
   endpoint" — yes, and it can equally run `sandbox update` directly.
2. A **browser extension** with `http://127.0.0.1/*` permission can read the token
   out of `sessionStorage`. No HTTP server can prevent this.
3. **Root** owns the machine. Out of scope.
4. The bootstrap URL in **terminal scrollback** — bounded to a spent value, not
   eliminated.
5. **Session logs are exec transcripts.** A token holder sees anything the guest
   printed. Not new, but the UI widens who trips over it.

### Security tests (write these first)

`TestNoTokenIs404`, `TestWrongTokenIs404` (incl. a one-byte-different token and a
prefix), `TestTokenCheckedBeforeExistence` (bad token + nonexistent vs bad token +
real session return **byte-identical** responses),
`TestForeignHostHeaderRejected` (table: `evil.example:PORT`,
`127.0.0.1.nip.io:PORT`, `localhost:PORT`, `[::1]:PORT`, `""`, bare `127.0.0.1`,
wrong port — **all rejected even with a valid token**; this is the rebinding
test), `TestCrossOriginPostRejected` (**and assert the session dir still exists** —
catches middleware-ordering bugs), `TestMutatingRoutesRefuseOtherMethods`,
`TestMutatingRoutesRequireJSONContentType`, `TestNoCORSHeadersEver` (every route ×
method), `TestNoSetCookieEver`, `TestSecurityHeadersOnEveryResponse` (incl. errors
and the SSE stream), `TestBootstrapIsSingleUse`, `TestBootstrapExpires` (injected
clock), `TestTokenNeverInAnyURL` (regex the embedded `app.js`; assert the log
writer never contains the token and renders `/o/<redacted>`), `TestTokenFileMode`
(`0600`, and **gone** after `Serve` returns),
`TestTokenFileDoesNotBecomeASession`, `TestSessionNameValidation` (`..`,
`%2e%2e%2f`, uppercase, 200 chars → 400 **and the fake records zero calls**,
proving the guard runs before the seam), `TestNonLoopbackAddrRefused`,
`TestNoInnerHTMLInAssets`, `TestRequestBodyCap`,
`TestShellCarriesNoDataWithoutToken`.

---

## M2 — Disk-only read routes and the session list

Every JSON response carries `"source": "disk"` or `"source": "daemon"`. That field
is the machine-readable form of the idle-timer contract, and the UI renders it.

`ops.go` defines a `sessions` interface over `internal/session` — the seam that
makes scope discipline type-enforced rather than a matter of vigilance. **It has no
`Exec`, no `WriteFile`, no `ReadFile`, no `Start`.** (`Update` arrives in M4 and is
the one deliberate addition.)

| Route | Backed by |
|---|---|
| `GET /api/meta` | version, root, poll interval, backend |
| `GET /api/sessions` | `session.List` + `session.DiskBytes` |
| `GET /api/sessions/{name}` | `session.LoadState` |
| `GET /api/sessions/{name}/policy` | pure `Spec` functions |
| `GET /api/sessions/{name}/logs?n=200` | `session.Logs` |

`policyView`: `summary` (**`Spec.Render()` verbatim**), `digest`, `zero_grant`,
`effective_hosts`, `effective_secret_names`, `registry_hosts`, `capabilities`
(from `capability.Lookup` — name, summary, scopes, secret names), `runtime` (from
`toolchain.Lookup`), `packages`, `forward_ports`, `set_env`, `persist`,
`idle_seconds`, `max_age_seconds`, `clone_command`
(`approval.Make(spec).StartCommand`).

`Info.Live` is derived from the daemon's **flock** (`../internal/session/state.go`
→ `lockHeld`), not from a socket and not from a remembered pid. So
running/starting/paused/stopped/dead is a genuinely live answer with zero daemon
contact — the disk-only path is not a stale path. This is also why the list view is
necessarily disk-based: there is no daemon to ask for a *list*.

Log tails clamped to `[1, 2000]` lines and 256 KB. Errors:

```go
type apiError struct {
    Error  string `json:"error"`          // err.Error(), byte-for-byte
    Kind   string `json:"kind"`           // not_running|timeout|invalid|not_found|unknown
    Source string `json:"source"`
    Hint   string `json:"hint,omitempty"` // uiserver's own words, separate field
}
```

Never rewrite a `session` error — its messages carry the recovery instructions
(`stopSession`'s "otherwise `kill <pid>`, then run this again"). `Hint` is where
our words go.

**Tests.** Fixtures: `t.TempDir()` as root,
`os.MkdirAll(session.Dir(root,name), 0o755)`, then `session.SaveState`. Build
states in **Go**, not JSON files, so a `Spec` rename breaks loudly. With no
`daemon.lock`, `Info.Live` is `dead` (or `stopped`). To get `running`/`paused` the
test **holds the flock itself** — `flock` is per open-file-description, so a second
`open` in the same process genuinely conflicts.

`TestDiskRoutesNeverDial` — plant a real
`net.Listen("unix", session.SocketPath(...))` with a connection-counting accept
loop; hammer every disk route 50× and assert **zero** connections.
`TestPolicyViewIsVerbatim` (`policy.summary == spec.Render()` byte-for-byte),
`TestLiveFromLock`, `TestStopReasonRendered` (all five `Stop*` constants),
`TestZeroGrantSurfaced`, `TestSessionErrorReachesClientVerbatim` (crafted
multi-line error, byte-identical JSON field), `TestNoExecOrFileRoutes` (enumerate
the mux's patterns against a literal list, so adding one fails a test rather than
passing review).

---

## M3 — Frontend, SSE, and lifecycle control

**Frontend: hand-written vanilla, no build step.** Three files
(`assets/index.html`, `app.css`, `app.js`), `//go:embed assets`, hash routing. The
binary is the trust artifact: a bundler puts a `node_modules` tree in the build
path of a security tool whose pitch is "installs nothing", and a reviewer would
read minified output instead of the JS that ships. It also costs the strict CSP.
The UI is a list, a detail pane, some buttons and two log panes — there is no
state-management problem here.

**Live updates: server polls disk, pushes over SSE.** One shared poller, started on
the first subscriber and stopped when the last leaves. 1s interval (`--poll`, floor
250ms). Each tick: `session.List` (one `ReadDir`, N small `ReadFile`s, N flock
probes), hash, broadcast **only on change**. `session.DiskBytes` is a `WalkDir`
over the whole VM dir — sample every 10th tick, and never for a session the detail
view isn't showing. Heartbeat comment every 15s.

**No fsnotify.** It is a non-trivial third-party dependency
(FSEvents/kqueue/inotify, each with its own edge cases) in a project whose pitch is
boring auditable dependencies; `state.json` is written temp+rename, which is
exactly the pattern naive watchers miss or double-fire on; and it would not remove
the poll anyway, because `Info.Live` comes from a flock probe and a dying daemon
touches no file we could watch. If the poll ever shows up in a profile, the fix is
a longer interval.

### What the user sees

**List view.** Header: version, session root, "reading state from disk · updated 1s
ago", a stream dot that goes amber when SSE drops. One row per session: name ·
state chip · kind (`ephemeral`, or `persistent · 4.2 GB`) · mounted (repo dir or
"scratch workspace") · uptime · forwards as clickable `http://127.0.0.1:PORT`
links · process count (marked *recorded*) · **why off** in words from `StopReason`
("idle timeout" / "lifetime cap" / "you stopped it" / "an update stopped it and did
not finish"). Grant pills: `net 3` `secrets 1` `pkgs 2` `caps 1` `persist` — or the
single word **zero-grant**, because that is the most important fact about a box.
Empty state names the CLI command to start one and says this page cannot.

**Detail view.** The policy panel is the headline: `Spec.Render()` **verbatim** in a
`<pre>` — the exact bytes the human approved; a re-worded version would be a second
source of truth for the approval screen, which is the bug class CLAUDE.md keeps
warning about. Beside it a structured breakdown: Network (each effective host
annotated with which capability or the registry grant contributed it), Secrets
(names, with "values are never shown and never on disk"), Capabilities (name,
summary, scopes, needed secrets), Packages + package manager, Ports, Env, Storage
(bytes + "only `destroy` deletes this"), Idle/Lifetime, the copyable `Digest`, and
"policy re-approved <date>" when `State.Updated` is non-zero. Plus **Clone this
policy** — the `StartCommand` with a copy button, captioned that it boots a *new*
session and still needs the approval step.

**Processes** render from `State.Processes` greyed, captioned *"recorded in
`state.json` — not asked of the box"*, with a **Check live status** button. Because
of M0's `touch()` refactor that probe no longer resets the idle timer, so it can
also run when the detail view opens. Probed rows gain a state chip, including
*"unknown — the box is paused, so nothing inside it is running or gone"*.

**Session log**: last 200 lines from disk, "load more" → 1000, readable even for a
stopped box. On Linux this is also where egress **denials** appear (`dialOut`'s
`"Egress denied: …"` lines) — surface them, but do not present the log as an access
log; see "Deliberately not in scope".

### Lifecycle

The four verbs are **jobs**: the handler returns `202 {"job_id":…}` and the work
runs server-side on `context.WithoutCancel` with its own timeout, so closing the
tab cannot abandon a booting VM. One in-flight job per session under a mutex; a
second request gets `409` with the *existing* `job_id` and the UI attaches to it.

| Route | Backed by | Exec queue? |
|---|---|---|
| `POST .../probe` | `Ping` + `ListProcesses` | no |
| `POST .../pause` | `session.Pause` | **yes** |
| `POST .../resume` | `session.Resume` | **yes** |
| `POST .../stop` | `session.Stop` | no |
| `POST .../destroy` | `session.Destroy` | via stop |

`probe` is a `POST` by design, not oversight — it contacts the box, so it must not
be triggerable by a link preview, prefetch or a rebound page's `<img>`.

**A blocked pause.** `session.Pause` sets a 2-minute deadline; the daemon's `pause`
calls `d.execs.acquire(ctx, "(pause)", nil)` — the `nil` busy callback means it
sends nothing while it waits, so the client just sits. Without touching
`internal/session`, the *job* publishes its own progress: at 2s, *"still waiting —
this box may be running a command. Pause takes the exec queue, which is one
deep."* Repeated with a growing clock. On the deadline the session error goes
through verbatim plus a `hint`. The user sees a waiting state with a clock, never a
frozen button.

*Follow-up, deliberately not in this plan:* `execQueue.acquire` already takes a
`busy func(holder string, held time.Duration)` and `execOne` uses it — `pause` and
`resume` are the two call sites left `nil`. Wiring them would let all three
surfaces say "waiting behind `pytest -q` (held 41s)". Trap: `lifecycleOp` decodes
exactly one frame, so it needs a loop that skips non-terminal frames. Worth doing,
worth its own review.

**Destroy** is the only operation in RunAnywhere that deletes a durable disk.
Visually separated, labelled with the cost (*"Destroy — deletes the disk (4.2
GB)"*), behind a modal naming the `VMDir` path and size, the workspace, the
processes going with it, and that nothing undoes it. **Confirmation is typing the
session name**, enforced *server-side*: the body is
`{"confirm_name":…,"digest":…}` and a mismatch is a 400 with no action, so a
scripted client faces the same gate as the human. The `digest` field is the other
half — if the box's recorded digest changed since page load (someone ran
`sandbox update`), 409: *"this box's policy changed since this page loaded; reload
and look again before destroying it."* Same reasoning as `UpdateDigest`'s replay
refusal. **No bulk destroy, ever.**

Buttons are disabled with a *reason* when they don't apply, and labelled with what
they do to the disk — **"Stop — parks it, disk kept"** on a persistent box versus
**"Stop — removes this session"** on an ephemeral one. That difference is the thing
users get wrong.

**Tests.** `TestProbeIsTheOnlyRouteThatDials` (the connection recorder again — *the
single most valuable test in the package*, the idle-timer invariant as a test),
`TestPauseJobReportsWaiting`, `TestOneJobPerSession`,
`TestDestroyRequiresMatchingConfirmName` (wrong name → 400, fixture intact),
`TestDestroyRefusesOnDigestDrift`, `TestSSEEmitsOnlyOnChange`,
`TestPollerStopsWithNoSubscribers`, `TestIdleExitShutsDown`,
`TestGracefulShutdown`.

Two real-daemon tests in `daemon_test.go`: `RunDaemon` needs only exported API
(`../internal/session/daemon.go` does `LoadState` → `holdLock` → `SaveState`, no
`claim`), so `SaveState` + `RunDaemon(ctx, root, name, sandboxtest.New())` in a
goroutine gives a real socket with no VM. `selftest` should **not** grow a UI case
— nothing in the UI is VM-dependent.

---

## M4 — Editing a box's policy

*Depends on the in-flight `sandbox update` work being committed.*

The GUI is the best surface RunAnywhere has for this. `DiffSpecs` produces
`+`/`~`/`-` rows with a `Widens` flag per change; `RenderUpdate` says what is
carried forward — the disk, the recorded processes, the packages that stay
installed even when dropped from the list. A terminal shows that as a wall of text.
A GUI shows it as a reviewable diff with the widening rows called out.

**Why this is legitimate despite "the composer and approver are the same surface".**
The digest machinery exists to protect the human from an *agent's* proposals. Here
the human is the composer — they are unchecking a host on their own box. There is
no agent to be protected from. What the GUI must not do is skip the ceremony: it
computes the new spec, shows `RenderUpdate(prev, procs)` in full, and calls
`session.Update` with the `UpdateDigest` derived from **the spec it displayed**.

Flow:

1. `GET /api/sessions/{name}/edit` returns the current spec plus the pickers'
   vocabularies (`capability.Names()`, `toolchain` runtimes, `registry.Managers()`).
2. The form edits a **draft**. Wildcard hosts must be rejected client- and
   server-side — `Spec.Validate` refuses them
   (`../internal/session/session.go`) and a host the firewall cannot enforce is
   worse on an approval screen than a failed start.
3. `POST /api/sessions/{name}/preview` →
   `{summary: RenderUpdate(...), changes: DiffSpecs(...), widens: bool, update_digest: UpdateDigest(prev), update_command: <copyable>}`.
   Boots nothing.
4. `POST /api/sessions/{name}/update` with `{spec, update_digest, confirm_name}`.
   The server **recomputes** `UpdateDigest` from the submitted spec and refuses a
   mismatch — the digest is a check, never an input to trust. Runs as a job (it
   stops and reboots the box).

UI rules for the review step: widening rows visually distinct and counted (*"3
changes, 1 grants new reach"*); `RenderUpdate` verbatim in a `<pre>` below the
structured diff; `checkUpdatable`'s refusal (dropping `--persist`) surfaced as a
disabled control with its reason, not as an error after submission; the
carried-forward section never collapsed — it is the half a human cannot work out
for themselves.

`ops.go`'s seam gains exactly one method, `Update`. `TestNoExecOrFileRoutes`'s
expected list grows by three routes and no more.

---

## M5 — The approval queue

*Depends on M4's plumbing. Everything below is opt-in; the default changes nothing.*

**What this actually buys, stated honestly.** Today the summary is rendered inside
a conversation the agent authors: it can paraphrase, truncate, bury it in
scrollback, or preface it with "this is routine". A window the agent cannot compose
into removes it from that path. That is the real win, and it is a UX property, not
a cryptographic one. Secondary wins: the human's absence becomes detectable rather
than assumed; there is a durable timestamped record of what was approved (there is
none today); and a yes becomes single-use with a TTL instead of a digest that is a
bearer token valid forever.

**What it does not buy.** The agent runs as the same OS user as the queue. Any
process running as that user can write `{"status":"approved"}` into the store and
call `start`. **No software-only signature fixes this** — any key the GUI could
sign with is readable by the same user. The record raises the cost from one tool
call to knowing the on-disk format. That stops accidents and unsophisticated prompt
injection; it stops nothing deliberate. Write that in `docs/approval.md` and in the
code comments. The phrase is **evidence of human presence, never proof**.

**Store.** `internal/approval` (same package as M0b — same domain). Records live
under `os.UserConfigDir()/runanywhere/approvals`, **not** the session root:
`RUNANYWHERE_SESSION_ROOT` is agent-settable and documented as such, so hanging the
queue off it would let the constrained party choose where its constraint lives.
Also, `session.List` would render approval subdirs as phantom dead sessions. Dir
`0700`, files `0600`, and **refuse to open** if the mode is wider or the uid is not
ours — same spirit as `install.sh` verifying the entitlement after the copy.

Record: `{schema, id, kind, spec (raw JSON), prev_spec, digest, summary, requester,
created, expires_at, status, decided, decided_by, deny_reason, approval_expires,
consumed}`. Spec held raw so an older record renders as the JSON that was approved
rather than being reinterpreted by a newer struct where an unknown field defaults.
States: `pending → approved|denied|expired|canceled`, `approved → consumed|expired`.
Approved gets its own **shorter** TTL (5 min default) — a yes that sits around is
not a standing grant. Consumption spends the record **before** the daemon spawns,
so a boot-crash loop cannot replay one yes; the error text must say the approval was
spent. One file per request; every mutation under `flock` on `queue.lock`, idiom
lifted from `../internal/session/liveness.go`. Lazy sweep on every call, no timer.
Cap pending at 32 and **refuse** past it, naming the oldest — queue flooding is an
attack on human attention, and rotating would let a flood push the real request out.

**Agent surface: a new `sandbox approval` verb, not a flag on `preflight`.**
`preflight` is pure today and both `sandboxUsage` and the skill sell it that way;
writing a queue record consumes a finite slot and pings a human. A request also has
a three-verb lifecycle (request/status/cancel), which is not a flag.
`approval request` reuses `specFlags` and `sf.build(dir)` **verbatim** — a request
and a start must describe the same policy through the same parser, or the
`makeSessionPreflight` drift bug is recreated one level up.

**MCP polls; it never blocks.** `Server.Serve` dispatches synchronously in one
loop, so a blocking wait would stall every other tool — `sandbox_exec` on unrelated
sessions, even `ping` — and the client's own timeout would then cancel the call
while the human is mid-decision. Two tools, `request_approval` and
`approval_status`, both returning immediately, with **no wait parameter at all** (a
cap low enough to be safe is too low to be useful, and the parameter invites raising
it). The CLI *may* wait — its own process, costs nothing:
`approval status <id> --wait 2m`, polling at 500ms. Say why in `approval_status`'s
tool description, since the model reads it.

Errors carry the action, via the existing `exitCodeError`: denied → exit 10 with the
reason verbatim and *"do NOT raise the same policy again — ask the human what to
change"*; expired → 12 with *"the human may not have the RunAnywhere window open"*;
still pending → 11 with the elapsed and remaining time. The expiry text must
**branch on the enforcement setting** — with enforcement on, mentioning the
`--approved` fallback would be an instruction to attempt the bypass.

**Enforcement: opt-in, default off, and hold that line.** Mandatory-by-default
breaks every existing agent flow and the documented skill; breaks the headless
Linux user CLAUDE.md names as primary (in CI, no desktop session — the same
reasoning that declined the Linux secret store); and makes the GUI a runtime
dependency of the CLI, which is a "user installs nothing" violation in spirit. Gate
it with a file (`os.UserConfigDir()/runanywhere/config.json`,
`{"approval":{"require_gui":true}}`), **not** an env var — an env var is inherited
from whatever launched the process, i.e. the agent's own harness, so the agent's
environment would decide whether the agent needs a human. Per-machine, per-user;
never per-repo, which an agent could create in a repo it was handed.

**One gate, one place.** The digest check currently exists twice —
`cmdSandboxStart` and the `sandbox_start` tool — and `Start`'s doc comment
disclaims it ("the digest gate lives with the caller"). Do not add a third copy.
Move both down: `StartOptions` gains `Approved string` and `Resumed bool`, and
`Start` does `Validate` → digest match → consume-record (when
`require_gui && !ZeroGrant() && !Resumed`) → `claim` → spawn. Delete the duplicated
checks, keeping only surface-specific wording by wrapping the error. `ZeroGrant()`
is the exemption predicate, exactly as it is for the digest check, so
`execute_code` stays a single call automatically. Resume is exempt — nothing can
widen.

**`Consume` must compare the summary, not just the digest.** The digest
deliberately excludes `Idle`, `MaxAge` and usually `Runtime`, so digest equality
alone would let a box boot with a 30-minute idle timeout under a summary the human
read as "no timeout" — the `makeSessionPreflight` bug class, recreated in the
record path. Byte-compare `record.Summary == spec.Render()` and it closes by
construction.

### Pre-existing hole this surfaces — worth fixing first, on its own

`Spec.Render()` writes user-controlled strings into a fixed label layout with `%s`
and no escaping, and its output goes straight to a terminal and into MCP tool text.
Three fields reach it unvalidated: `RepoDir` (only "is an existing directory" — and
an agent can *create* `$'/tmp/x\n  Network   none — all egress denied'`), `SetEnv`
keys and values (only the `K=V` split; over MCP an arbitrary JSON object — and ANSI
escapes on the terminal path can overwrite rows already printed), and `SecretNames`
(**no validation at all** — `Spec.Validate` never touches them).

So the approval screen is forgeable today, on both existing surfaces. The framing
that makes this a defect rather than a judgement call: **the project already applied
exactly this reasoning to hostnames and got it right** — `internal/egress`'s
`canonName` refuses non-ASCII because "a homograph in an approval summary attacks
the one human gate this product has". The other three fields on the same screen got
none of it.

Fix at the source, in `Spec.Validate`, not at the sink: `SecretNames` and `SetEnv`
keys to `^[A-Za-z_][A-Za-z0-9_]{0,63}$` (they are env var names — the natural
alphabet, free); `SetEnv` values and `RepoDir` reject Unicode `Cc`/`Cf`/`Zl`/`Zp`
and the bidi overrides `U+202A`–`U+202E`/`U+2066`–`U+2069`, with `RepoDir` also
`filepath.Clean`-stable and length-capped. One change, closes it for terminal, MCP
and GUI alike. `TestStartCommandRoundTrip`'s table (`"a;b|c"`, `"hello world"`,
`"$HOME/venv"`, the space-containing repo dir, every `SecretNames` entry) stays
green; new refusal cases belong in `session_test.go`.

### GUI rendering rules for the approval pane

Never HTML, never markdown, no link auto-detection (a clickable link in an approval
dialog is a phishing surface handed to the agent). Structured rows where **the UI
supplies the label and the record supplies only the value**, so fabricated
label-shaped text lands visibly inside a value cell — then the `Summary` bytes
below, because that is what the gate compares. Per-field caps with truncation
rendered as UI chrome (a `+12 more` chip), never an ellipsis character, which a
crafted value could forge. Mark `xn--` labels with a badge and show the decoded form
labelled as decoded. When the summary exceeds the viewport, **disable Approve until
it has been scrolled to the end** — deliberately annoying, correct for something
seen a few times a day. Decision buttons live outside the scrollable region, Deny
default-focused, **no Enter-to-approve**. No countdown clock next to Approve (expiry
is denial by omission, a safe direction; time pressure is the oldest
social-engineering lever). Show provenance labelled **self-reported** — pid, cwd,
client name — and never render an app icon or friendly badge for it, which would
manufacture trust we do not have.

### Anti-CSRF on the decision route, specifically

`POST /api/approvals/{id}/decision` is an approval-clicking API on localhost.
Beyond M1's guard, add a nonce generated per page load and held **only in server
memory**. The RunAnywhere-specific twist that makes this non-optional:
**RunAnywhere forwards guest ports to localhost**, so sandboxed code can serve a
page in the user's browser that POSTs to the GUI. That is a CSRF path from inside
the sandbox to the approval surface. Write it in the handler comment so nobody
later "simplifies" the nonce away. And name it accurately in the docs:
well-executed obfuscation against a shell command, not a boundary against a process
that can read our memory.

### Stronger, later (optional, out of this plan)

A **Secure Enclave key gated on user presence** is the one option that moves the
boundary rather than raising a cost: `SecKeyCreateRandomKey` with
`kSecAttrTokenIDSecureEnclave` and a `.userPresence` ACL, so the private key is not
extractable even by the same user and the Enclave signs only after Touch ID.
`LocalAuthentication` **alone is not enough** — its result is a boolean our own
process observes, and an attacker simply doesn't call it. The darwin build is
already cgo and codesigned, so the cost is linking two frameworks — but it should
wait for CLAUDE.md step 10's Developer ID work, because Enclave items bind to the
signing identity and ad-hoc signing makes that binding weak across rebuilds. A
**privileged helper is the wrong answer**: it is an install, needs admin, needs root
on Linux, and barely beats the Enclave key. Linux has no equivalent inside the
constraint, so the honest position mirrors the existing keychain/env split:
presence-backed on macOS, evidence-only on Linux.

**Cheap interim worth more than any software signature:** have the UI track which
ids it has itself seen pending, and flag a record that appears already-approved as
*"not raised through this window"*. A forgery then leaves a visible discrepancy.

---

## Deliberately not in scope

- **Live egress connection log.** Today Linux logs *denials only*, as unstructured
  prose from `dialOut`'s `i.logf` into `session.log`; an *allowed* dial produces no
  line at all. macOS logs nothing host-side — nftables drops inside the guest and
  the ruleset has no `log` statement. Doing this properly means structured,
  timestamped, allow-and-deny egress events on both backends. It is a real feature
  and a good one; it is not a GUI feature, and building it inside the GUI would put
  the instrumentation in the wrong package.
- **CPU/memory metrics.** `sandbox.Instance` has **five methods and zero getters**
  — no status, no ports, no IP, no stats. This needs a new method on the seam
  implemented per backend. `session.DiskBytes` already covers disk, which is the
  number people actually ask about.
- **Exec, file write, file browse, starting a session.** Enforced by the `sessions`
  seam's method set and `TestNoExecOrFileRoutes`, not by vigilance.
  `ReadFile`/`ListFiles` exist and are workspace-scoped, so a browser is cheap —
  but it widens what a token holder reaches for no benefit this plan needs.
- **Windows.** CLAUDE.md's remaining build-order item. The UI is pure Go +
  `go:embed` and will build there when a backend exists.

---

## Verification

**Per milestone:** `go test ./...` and `go vet ./...` — everything here is testable
with no VM and no entitlement. `internal/uiserver` tests use `httptest` + a temp
`RUNANYWHERE_SESSION_ROOT`; the two real-socket tests use `session.RunDaemon` with
`sandboxtest.New()`.

**End to end on a Mac**, after `./scripts/build.sh`:

1. `./runanywhere selftest` — must still pass; M0c touches the daemon.
2. Boot four boxes: one ephemeral zero-grant, one
   `--persist --registries --pkg requests --forward 8000` with a managed process,
   one paused, one deliberately broken (`kill` the daemon) to exercise the `dead`
   path.
3. `./runanywhere ui` → open the printed URL. Check: all four listed with correct
   state chips; the persistent box shows its real disk size; the policy pane
   matches `./runanywhere sandbox preflight` output byte-for-byte; forwards are
   clickable and reach the guest; the killed box reads `dead`.
4. **Idle-timer check (the invariant M0c exists for):** start a box with
   `--idle 1m`, leave the UI open on its detail view, and confirm it still parks
   itself on schedule. Then confirm an `exec` does reset the timer.
5. Lifecycle: pause (with a live forward open — that is the pause/forwarding bug's
   reproduction), resume, stop the ephemeral one (gone), stop the persistent one
   (parked, disk kept), resume it, then destroy it and confirm `VMDir` is gone.
6. Blocked pause: start a long `exec`, then pause from the UI — expect the waiting
   note with a clock, not a frozen button.
7. M4: edit the persistent box to remove a host; confirm the diff marks it
   narrowing, the carried-forward section names the disk, and the box comes back
   under the new policy with the old host now refused.
8. M5: `sandbox approval request --registries <dir>` from a terminal, approve in
   the UI, confirm the start succeeds and the record is consumed; then repeat and
   confirm the second start is refused as already spent.

**Security spot-checks by hand** (the tests cover these, but confirm once against a
real browser): `curl` the API with no token → 404; with `Host: evil.example:PORT`
and a valid token → 404; a cross-origin `fetch` from a `file://` page → refused;
and confirm `<root>/.ui-token` is gone after Ctrl-C.

## Lockstep updates (CLAUDE.md conventions)

- **`docs/uiserver.md`** (new), shaped like `docs/mcpserver.md`: the route table
  **with the `source: disk|daemon` column** (that table is the documented form of
  the idle-timer contract), the threat model including the "cannot be defended"
  list verbatim, the token's storage/mode/lifetime, and the no-build-step decision.
- **`docs/approval.md`** (new, M5) — the store, the states, and the honest-limit
  section.
- **`docs/README.md`** — the index currently frames everything as *"The agent
  surface"*; the UI is the one package whose user is the **human**, so the framing
  sentence changes, not just the row. Drop the "a control-plane surface" line from
  Direction.
- **`docs/session.md`** — M0c's activity classification, and M5's gate moving into
  `Start`.
- **`cmd/runanywhere/main.go`** — `usage` entry that says what the UI *cannot* do.
- **`CLAUDE.md`** — a new build-order item (renumber the `⬜` Windows item), plus
  four invariants: the UI dials a socket only on explicit user action and
  `docs/uiserver.md`'s route table is the contract; the loopback server is
  authenticated and origin-checked or it is a remote-destroy button, and loopback
  is not a permission boundary; the policy a UI shows is `Spec.Render()` verbatim,
  because a re-worded rendering is a second source of truth for the approval
  screen; an approval record is evidence of human presence, never proof. Plus a
  working-conventions bullet on `go:embed` and no JS toolchain. Then
  `command touch CLAUDE.md`.
- **`README.md`** — `runanywhere ui` in the human CLI section, with the
  loopback/token note.
- **`.claude/skills/use-runanywhere/SKILL.md`** — no obligation for M0–M4 (the UI
  grants nothing and is not an agent surface). **Required for M5**, and it is the
  highest-risk prose edit: it must describe both flows and how an agent knows which
  machine it is on without probing. Add `approval_required` / `approval_mode` to
  `preflight`'s output so that is one rule, not a guess.
- **`scripts/build.sh`, `release.yml`** — **no change**; `go:embed` is handled by
  `go build`. Worth saying in the PR so nobody goes looking.
