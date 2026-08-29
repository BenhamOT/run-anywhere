# RunAnywhere

## What this project is

RunAnywhere is an open source tool that lets AI agents run code locally
on the user's machine, safely. An agent (Claude Code, Codex, any MCP
client) gets an ephemeral VM sandbox with deny-by-default network egress
and no host filesystem access except what a human approved. The agent has
`execute_code` for zero-grant snippets, and persistent sessions for
build, test, and debug loops on a repo — point one at a GitHub URL or a
local directory, declare the runtime and the packages that the work
needs, and iterate inside the VM. The same binary works for a human at a
terminal.

**One-line pitch:** "the sandbox your agent runs code in — locally, on
your machine, with nothing else on it touched."

**Motivation:** AI assistants made it easy to produce code and not easier
to trust it. There is now much more code worth a run than code worth
trust, and no local tool closes that gap without a request that the user
first install a container stack.

**The hard constraint that shapes everything:** the user installs NOTHING
except RunAnywhere itself. No Docker, no WSL2 pre-install, no runtimes.
RunAnywhere must contain or bootstrap its own isolation layer on each
platform. This is the one thing that nothing else in the space does, so
it is not negotiable — and it is hardest to keep on Windows, which is
exactly where the risk sits.

**The primary user is an AI coding agent that runs code on its operator's
machine.** "Clone this repo and run it", "write a script and run it",
"does this project's test suite pass" — today all of that happens with no
sandbox, on a laptop, with real credentials in the environment. There is
no good local answer: the funded competition (E2B, Daytona, Modal,
Cloudflare Dynamic Workers) is cloud-first and billed per second.
Local-first + zero-install + declarative egress + keychain-scoped secrets
is unoccupied ground. This user also solves our distribution problem —
their agent installs RunAnywhere because its operator said so, and no
stranger is asked to trust an unfamiliar binary. The human operator
appears in exactly one place: approval. Everything else is designed for
non-interactive use by the agent, and each command must fail with an
error that an agent can act on.

**What this means for design decisions:** the pre-flight approval screen
and the deny-by-default egress policy are the product, not safety add-ons
on a convenience tool. Convenience is the axis where cloud sandboxes and
hosted links win; containment and legibility are the axis where nothing
else competes. When a feature trades a legible security story for a
smoother experience, the security story wins.

## The session model (the product surface)

A session is a **fixed, human-approved policy** (`session.Spec`) plus one
VM that a background daemon holds. The spec declares everything that the
sandboxed code will ever be able to touch:

- **repo dir** — a local checkout (or a fetched GitHub URL) mounted
  read-write at `/app`. When it is absent, the session gets a private
  scratch workspace that dies with it.
- **runtime** — a toolchain provisioned at boot (`python3`, `python+uv`,
  `node`, `go`, `rust`, `ruby`, `bash`). It grants no capability, so it
  is not part of the approval digest.
- **packages** — dependencies that the agent proposes. The package
  manager of the runtime (pip, npm, gem) installs them at boot, with
  provision-phase egress. Agent-chosen code that enters the guest IS a
  grant: the list goes on the approval summary and into the digest.
- **network** — the egress allowlist (deny-by-default), and/or
  `--registries`, which grants the package registries of the runtime
  (pypi/npmjs/rubygems — `internal/egress/registry`) for the full
  session. Both the flag and its expansion go on the summary and into the
  digest, and the deny-by-default firewall stays on in each case.
- **persistence** — `--persist` keeps the guest disk of the environment
  when it stops, so `sandbox resume` attaches to the same box again and
  does not boot a new one. It makes nothing that the session can reach
  wider, but it leaves a durable VM on the machine that outlives the
  human's attention, so it is a grant: summary, digest, and
  non-zero-grant. The disk is bound to that digest — only the approved
  policy can attach again, and `sandbox destroy` is the only operation
  that deletes it.
- **secrets** — names only. The values come from the OS keychain or the
  environment, go in as environment variables, and are never on disk or
  in argv.
- **ports** — guest ports forwarded to localhost.
- Plus operational settings (idle timeout, max-age lifetime limit) that
  grant nothing.

Next to these are lifecycle verbs that grant nothing: `pause`/`resume`
(stop the guest for a time and bring it back — `resume` also boots a
stopped persistent environment, with the spec it already recorded),
`stop` (removes an ephemeral session, parks a persistent one), and
`destroy` (the only operation that deletes a durable environment).

One verb does the opposite and is the exception that shows the rule:
**`update`** (MCP `preflight_update` / `sandbox_update`) moves a box that
exists onto a policy with a *new approval*, and restarts the box under
that policy. A policy is fixed for the life of a boot, not of an
environment — so an edit is a new approval plus a new instance, never a
change to a running one. Only the fields passed change (an edit that
reset the rest would remove grants by omission). Approval is always
required (an update that makes the policy narrower still re-binds a disk
that was written under the old policy). The approval token is a digest of
the *transition*, not of the destination. And a drop of `--persist` is
refused, because that would delete a disk that only `destroy` may delete.

**Managed processes** are the other half of the surface, and they grant
nothing either. An `exec` runs a command and waits for its end.
`sandbox process start|stop|list|logs` (MCP: `start_process` /
`stop_process` / `list_processes` / `process_logs`) is for the work that
is *supposed* to continue — a dev server, a worker. A process gets a
name, its own log inside the guest, a status that comes from a probe of
the guest and not from memory, and an off switch. It stays out of the
exec queue, and a session with one that runs does not idle out. It runs
the commands that an exec could already run under the same approved
policy, so it is absent from the grant lines of
`ZeroGrant`/`Digest`/`Render`. The one exception is `--autostart` (replay
on each boot of a `--persist` environment). Autostart is opt-in for each
process, named on the approval screen of a persistent environment,
written to the log by name on each boot that replays it, and — since
2026-08-05 — gated on an explicit `--confirm-autostart` /
`confirm_autostart` when it is turned ON for such an environment. The
daemon enforces the gate, so no surface can be the weak one.
`process edit` changes what a process is (command, ready port, autostart)
and does not touch what runs. `process restart` is the apply step — and
also the answer to "the code changed but the server is still the old
one".

Approval has two forms, with the same facts: the interactive TTY prompt
on `sandbox start`, or the agent path — `sandbox preflight [--json]`
gives the summary plus a spec digest, a human approves in the agent's
conversation, and `start --approved=<digest>` refuses on drift. A
**zero-grant** spec (nothing granted at all) starts with no ceremony —
that is what makes `execute_code` a single tool call. `confirm` fails
hard on non-TTY stdin; there is no flag that skips approval. After the
start, no exec can make the policy wider. Package installs in the middle
of a session (`sandbox install` / `install_packages`) are permitted only
when the approved policy already allows registries.

## Security posture

This is the headline feature, not a footnote. A user who wanted
convenience alone has cheaper options; the reason to use RunAnywhere is
that it will run code that you have not read.

- Untrusted code + agent-proposed specs = treat each repo and each agent
  request as possibly hostile toward the human's machine and toward the
  approval flow.
- A strict, legible sandbox policy: no host filesystem access except the
  approved repo directory; run-time network deny-by-default except the
  approved allowlist. Install egress gets explicit approval — boot-time
  package installs, or session-wide with `--registries`, which expands to
  the registry hosts of that runtime and does not turn the firewall off.
  Note the hole that stays: the provision phase itself has no firewall
  yet (see the known gap).
- **A pre-flight approval screen** before anything runs — a
  human-readable summary ("This session wants: your repo mounted at
  /app, packages requests and numpy via pip, network access to
  api.anthropic.com, your ANTHROPIC_API_KEY") with a digest that `start`
  refuses to boot without.
- Secrets live in the OS keychain (`runanywhere secret set` stores them
  there and reads the value from stdin, so it never touches argv). They
  go in as environment variables at launch, with one scope for each app.
- Agent-supplied package names must pass a strict character-set check,
  and the code quotes them into install commands that RunAnywhere wrote —
  no hidden flags, no shell syntax.

## Build order and current status (updated 2026-08-26)

The project is a working end-to-end agent sandbox on macOS and Linux. The
per-package documents in `docs/` are the detailed source of truth — keep
them current together with this summary (the README carries no status
section, and this is intentional).

1. ✅ Sandbox backend interface + macOS backend — `internal/sandbox` (the
   backend seam plus a fake in memory) and `internal/sandbox/vz`: a real
   Linux VM on Apple Virtualization.framework (Ubuntu cloud image,
   APFS-cloned disks, cloud-init, virtio-fs mounts, exec and port
   forwarding over SSH), plus deny-by-default nftables egress enforcement
   in the run phase. `runanywhere selftest` is the backend's end-to-end
   acceptance test and passes.
2. ✅ The agent-execution surface (2026-07-21/22): persistent sandbox
   sessions (`internal/session` — a detached daemon for each session
   behind a unix-socket JSON protocol, digest-checked approval, a
   zero-grant fast path, scratch workspaces when there is no repo,
   workspace-scoped file transfer with an 8 MB limit, the idle and
   max-age lifecycle), the MCP server (`internal/mcpserver`,
   `runanywhere mcp`, digest enforced on the server side, `execute_code`
   as the code-interpreter shape), secrets (macOS keychain plus
   environment injection, `internal/secrets`), GitHub fetch without git
   (`internal/fetch`), and the `use-runanywhere` Claude Code skill
   (`.claude/skills/use-runanywhere/SKILL.md`).
3. ✅ Language/package expansion + proposed installs (2026-07-23):
   `internal/toolchain` now provisions python3, python+uv, node, go,
   rust, ruby, and bash, and maps package installs for each runtime
   (pip/npm/gem) behind a validated package-name alphabet.
   `Spec.Packages` lets an agent propose dependencies that go on the
   approval summary and into the digest and install at boot.
   `sandbox install` / `install_packages` cover installs in the middle of
   a session, in sessions approved with registries. The MCP server logs
   each request and tool call (stderr by default, `--log-file` for a
   durable audit record). `sandbox preflight`/`start` and the MCP
   `repo_dir` argument accept a github.com URL directly.
4. ✅ Capability-scoped agent environments — a thin vertical slice
   (2026-07-27): the first step of the "Docker Desktop for agents"
   change of direction, toward isolated boxes that an agent runs
   *inside* (not only code sent in). `internal/capability` maps a named
   capability (`email-gmail`, `llm-anthropic`) to a scoped egress
   allowlist plus the secret names that its connector reads.
   `Spec.Capabilities` folds that expansion into the enforced policy
   through `EffectiveHosts`/`EffectiveSecretNames`, and goes on the
   approval summary and into the digest like each grant (a capability
   makes a spec non-zero-grant). It shows on the CLI (`--capability`) and
   MCP (`capabilities`). The bring-your-own-agent shape is the operator's
   own agent that runs inside the box, limited to the hosts of the
   capability — for example Gmail plus Anthropic for a drafting agent.
   RunAnywhere stays keyless and LLM-free — the box is scoped here; the
   agent does its reasoning inside it. The foundations that stay (scope
   enforcement, a control-plane surface) are planned, not built;
   persistence and re-attach landed as step 6.
5. ✅ Real egress scoping — `--registries` no longer means all egress
   (2026-07-27): `internal/egress` is the policy language (canonical
   hostname parsing, exact and single-label-wildcard patterns, `Policy`
   with `Allow`/`Hosts`/`Merge`), and `internal/egress/registry` is the
   host table behind the registry grant (pip → pypi.org +
   files.pythonhosted.org, npm, gem) plus the toolchain's own
   provisioning hosts. `sandbox.Command` replaced `AllowRegistries` with
   a `Phase` (`PhaseProvision`/`PhaseRun`), and
   `NetworkPolicy.EgressFor(phase)` is the single place where the
   phase→allowlist map lives, so a backend cannot disagree with the
   approval screen. The vz lockdown now keys on `PhaseRun` and not on the
   registry flag, and that is what makes it apply in **every** session —
   before this, a registries-approved session ran with no firewall at
   all. `Spec.Validate` makes the allowlist canonical (and, since the
   review pass, capability names through `capability.Canonical`) in
   place, so a different spelling of a grant is not a policy change.
   Wildcards parse but are refused by both `Validate` and the vz
   renderer, because a resolve-and-pin firewall cannot enforce one, and a
   line on the approval screen with no enforcement is worse than a failed
   start. `selftest` got a second VM that shows a registries session
   reaches pypi.org and is blocked from google.com. `docs/egress.md`
   records both new packages.
6. ✅ Persistence and long-lived environments (2026-07-28): `--persist` /
   MCP `persist` makes a session a durable environment whose guest disk
   survives a stop, so an agent can live in a box for weeks and does not
   build it again for each task. Persistence is a grant (summary, digest,
   non-zero-grant — so `execute_code` can never get one), and **the disk
   is bound to the digest that created it**: `session.claim` refuses a
   start whose policy digests differently, and does not attach again.
   That is what stops state written under a wide grant from reaching a
   session approved under a narrow one. The seam got `Spec.StateDir`
   (persistence as a caller-owned *location*, never a policy: set →
   `Create` attaches again, `Close` keeps) plus
   `Instance.Pause`/`Resume`. Lifecycle: a stop parks (`StatusStopped`,
   disk kept), `Resume` unpauses or boots again with the recorded spec
   (no new approval — nothing can get wider), `Destroy` is the only
   delete, and `State.Provisioned` lets a resume skip runtime setup and
   boot installs. In the vz backend a persistent instance keeps its
   cloud-init identity, its MAC (which must persist *with* the hostname —
   see the docs), and its SSH key next to the disk. `selftest` got a
   third VM that shows guest-disk state survives a stop and a re-attach,
   and that pause/resume keeps the box usable. Not built: VM-state
   snapshots — but the probe now in `selftest` reports that Apple *does*
   support save/restore for our configuration on macOS 15.6 / arm64, so
   that is an opportunity, not a blocked path.
7. ✅ Long-running processes get a home in the session model
   (2026-07-29) — the last thing between an agent and "start the dev
   server, then curl it". Three repairs with one root cause (the surface
   assumed that each command terminates): (a) `runGuest` in the vz
   backend takes an exec's result from the remote **exit status** and not
   from `ssh.Session.Wait`, whose channel-EOF dependency let any process
   that got the SSH pipes decide when a command was "complete" — a
   detached `uv run` server jammed the session's full exec queue, with no
   message and with no recovery over MCP; (b) **managed processes**
   (`internal/session/process.go` plus four daemon ops, on both
   surfaces): named, supervised, launched under `setsid` with a log for
   each process on the guest disk, liveness probed from the guest (the
   pid in `/dev/shm`, a tmpfs, so it is boot-scoped by construction — the
   same logic as the daemon's flock), state in `state.json`, and opt-in
   replay on resume; (c) idle now means "no client contact **and**
   nothing that runs", and each stop records its reason
   (`State.StopReason`) so `sandbox list` can answer "why is my thing
   off?". Plus: a busy exec queue tells the caller what holds it and does
   not hang, and each exec runs in its own session, so a canceled one no
   longer leaves an orphan `bash → uv → server` tree behind (which
   collected in a `--persist` box). `selftest` got the exec half on a
   real VM; the process half is covered against the fake backend.
8. ✅ A pause can no longer destroy the box (2026-07-29) — the same class
   of bug as step 7, one layer down: that surface assumed each command
   terminates, this one assumed the guest connection outlives everything
   on it. An instance holds exactly one SSH connection, and each exec,
   liveness probe, and forwarded port rides it. A **forwarded port stays
   reachable from the host for the full pause**, so a connection that
   arrived then went into a guest with stopped vCPUs. Nothing
   acknowledged it, the host TCP stack stopped after about 2 minutes, and
   the connection that everything else used was gone for good —
   `dialGuest` ran once at boot and nothing dialed again. The listener
   stayed open the whole time, so the box came back with a `ready` report
   and answered each connection with an immediate reset: it read as a
   broken server, not a broken tunnel, and one browser tab left open on
   `localhost:8080` was sufficient to cause it. Two halves, both
   necessary: `Pause` closes a forwarding gate *before* the vCPUs stop (a
   forwarder now asks for the connection once for each accepted
   connection and does not capture one, so a paused box refuses fast and
   keeps its host address), and `Resume` probes the old connection and
   dials again when it did not survive — it makes nothing inside the
   guest again, because the guest never rebooted. `sandbox.Instance`
   states both as backend obligations. Covered three ways: real
   in-process SSH server tests for the forwarder (`forward_test.go`, no
   VM necessary, and they fail against the old behavior), a `sandboxtest`
   fake that can model a dead transport (`BreakTransport`) for the seam
   contract, and `selftest`'s persistence case, which now pauses with a
   live forward and connects through it.
9. ✅ The Linux backend (2026-07-30) — `internal/sandbox/linuxns`,
   `linux-rootless`: a rootless container of kernel namespaces (user,
   mount, pid, net, ipc, uts) with a **single** uid/gid map, so the host
   user is uid 0 inside and no setuid helper (`newuidmap`) is necessary —
   an install of one would break the constraint that the project exists
   for. The root is an overlay of a shared Ubuntu 24.04 base tree
   (downloaded once, checksum-verified, then *prepared inside a sandbox
   of this backend*: python3, pip, curl, ca-certificates, procps) plus an
   upper layer for each instance, the repo bound at `/app`, a private
   /proc, /dev, /tmp, /run, then `pivot_root` with the old root detached.
   RunAnywhere runs itself again as the sandbox's init (`linuxns.InitArg`,
   dispatched in `main.go` before everything else — a program that fails
   to route it gets a child that runs *itself* inside the namespaces).
   One socketpair carries exec, dial-in, dial-out, freeze/thaw, with
   descriptors passed next to the frames.

   The egress story is the interesting half and is **stricter than
   vz's**. The netns of the sandbox is empty — no interface, no route, no
   resolver — so deny-by-default belongs to the kernel, not to a
   firewall. The single way out is an HTTP+SOCKS5 proxy that init serves
   on loopback. Each connection it accepts becomes a "dial this host for
   me" request that the *host* answers only if the approved policy
   permits that name. Three results: the check is for each connection
   **by name** (so wildcards are enforceable here, and DNS rotation is
   not a problem); the **provision phase gets the same police**, which
   closes the gap that vz still has; and resolution happens on the host,
   so loopback and link-local get a refusal however an approved name
   resolves — an allowlist entry can never become a route to the host's
   own services or a cloud metadata endpoint. The cost, stated plainly:
   only proxy-aware clients get out (everything that `internal/toolchain`
   drives is; a raw TCP client fails closed).

   Verified end to end on a real Linux kernel as a non-root user: all
   seven runtimes provision, `pip install` operates under a
   registries-only policy, exec, cancellation, and detached processes,
   port forwarding, pause/resume through a live forward, and persistence
   through the overlay upper layer. `runanywhere selftest` passes on both
   backends.

   **Not done, and this is intentional:** the Linux secret store.
   `internal/secrets` still falls back to `nullStore` plus environment
   resolution, because Linux has no keychain here. A Secret Service
   (D-Bus) implementation needs a desktop session to mean anything, and
   the primary Linux user — an agent in CI or on a headless box — has no
   keyring for it and already supplies secrets by environment, which
   works today. Untested credential code was the worse trade.
10. ✅ Editing a box that already exists (2026-08-05) — the missing verb:
    everything before this could create a box and destroy one, so an
    environment that turned out to need one more host was a rebuild, and
    a persistent one was a rebuild that the human had to be talked into.
    `sandbox update <name>` (MCP `preflight_update` / `sandbox_update`)
    gets a new approval for a policy and restarts the box under it.
    The shape follows from two facts already in the code. First, **a
    policy can only apply on a new instance**: both backends latch the
    run-phase allowlist on the first run-phase command and never lift it,
    and secrets and the mount are fixed at `Create`. So an update stops
    the box and boots it again — there is no "apply what we can, live"
    path, and this is intentional, because a policy half in force is a
    policy that nobody approved. Second, **a persistent disk is bound to
    the digest that created it** (`claim` refuses everything else), so an
    update is exactly the act that re-binds it, and it is built as the
    one caller with that permission: it carries the box's durable records
    across (`Created`, `Workspace`, `Provisioned`, `Processes`) and
    writes the digest of the new policy, but only after a human approved
    that specific move. Hence `Spec.UpdateDigest(prev)` — a digest of the
    **transition** (session name + from-digest + to-digest), so an
    approval cannot be used again against another box or against one that
    has since moved — and `Spec.RenderUpdate`, which starts with the diff
    (`DiffSpecs`/`Widens`, because nobody finds one new host in a list of
    nine) and then states what a human cannot see at all: the disk
    carries old state into the new policy, a dropped package stays
    installed on a disk that exists, and autostarted processes run under
    the new policy on the restart that the update performs. Approval is
    always required here — also for an update that makes the policy
    narrower, and also for a zero-grant session — and a drop of
    `--persist` is refused, so it does not become a second way to delete
    a disk. Only the fields passed change, on both surfaces, for the same
    reason that `Autostart` is a `*bool`: on the CLI with `flag.Visit`
    (`specFlagSet.apply`), over MCP with key presence in the raw JSON
    (`plannedUpdate`), because an absent field and a zero value are
    otherwise the same thing, and an omission is the one change that an
    approval screen cannot show. An ephemeral session survives its own
    update — the stop half (`stopKeeping`, the `keep` flag on the stop
    op) keeps the session directory, so the `/app` workspace and the
    process records are still there for the boot that follows, where a
    normal stop would have deleted them. Next to it, the same
    edit-then-apply split for the work inside the box: `process edit`
    changes a process's command, ready port, or autostart and does not
    touch what runs (it is also the only way to change one that is up,
    because `start` refuses that), and `process restart` is the apply
    step — one op, not stop+start, so a restarted process is *running*
    and not stopped-then-started, and an autostart replay still brings it
    back. It is also the answer to the failure that agents hit all the
    time: a file written to `/app` or a package just installed is
    invisible to a server that started before it. To turn autostart on
    for a persistent environment now needs `--confirm-autostart` /
    `confirm_autostart`, checked in the daemon and not in each surface.
    Covered against the fake backend: the re-bind (and that the policy
    the box moved *away from* can no longer attach again), provisioning
    and processes that survive, an ephemeral workspace that survives, the
    refusal to drop persistence, the widen/narrow classification of the
    diff, and — in `cmd/runanywhere` — an update-command round trip in
    the shape of `TestStartCommandRoundTrip`, which for a delta has one
    more thing to catch: a field that the printed command forgets does
    not go away — it silently keeps its old value.
    Two bugs from this step are worth memory, because reading did not
    show either one. (a) `specFlags` was refactored into a struct that
    holds `*stringList`/`*intList`, initialized as `&stringList{}` — an
    EMPTY slice, not a nil one. The digest is JSON, so each spec with no
    packages started to digest `[]` in place of `null`, and the printed
    `start` command refused its own `--approved` value;
    `TestStartCommandRoundTrip` caught it immediately. Use
    `new(stringList)`. (b) `CheckUpdatable` was only called at apply
    time, so `update --persist=false --dry-run` rendered a full approval
    screen — with the "disk is KEPT" line that a drop of `--persist` is
    exactly the falsification of — spent the human's yes, and only then
    failed. Both surfaces now call it before they render anything, and
    `Update` still calls it too.
11. ✅ The desktop UI and the approval queue (2026-08-09) — the human's
    window, built to `docs/desktop-ui-plan.md` (now folded into
    `docs/uiserver.md` + `docs/approval.md`). `runanywhere ui` serves a
    loopback-only HTTP server with an embedded hand-written frontend
    (`internal/uiserver`, `go:embed`, no JS toolchain): each sandbox
    listed with liveness from the daemon's flock (`session.InfoFor` —
    zero daemon contact, so the UI is invisible to idle timers,
    `TestDiskRoutesNeverDial`), each box's policy shown as
    `Spec.Render()` exactly as rendered, next to a structured breakdown,
    lifecycle verbs as server-side jobs (202 + job id, one for each
    session, a blocked pause publishes a clock), destroy behind a
    server-side typed-name + digest gate, and policy edits through
    `session.Update` with the diff and `RenderUpdate` shown before a
    server-side recomputed `UpdateDigest` applies it. Security: a bearer
    token (0600 file under the session root, header-only, constant-time),
    a single-use bootstrap URL that expires, a strict Host allowlist (the
    DNS-rebinding defense), a full CSRF gate on each POST, a uniform
    empty-404 rejection with the token check before the existence check,
    a CSP with no unsafe-inline, no cookies ever, and loopback-only
    enforced at `New`. Prerequisites landed with it:
    `session.ValidateName` (the name alphabet as an exported filesystem
    guard), the preflight pair moved to `internal/approval` (round-trip
    tests unchanged), and the daemon's idle-timer classification as data
    (`opTable` — ping/list_processes/process_logs/pause no longer reset
    idle; the file ops do). The M5 half: `internal/approval/queue` —
    durable approval records under
    `os.UserConfigDir()/runanywhere/approvals` (never the agent-settable
    session root), pending→approved/denied/expired/canceled, a 5-minute
    single-use yes consumed (digest AND byte-equal summary) inside
    `session.Start` before the daemon spawns; `sandbox approval
    request|status|cancel` and MCP `request_approval`/`approval_status`
    (non-blocking by design); opt-in `approval.require_gui` in
    config.json (a file, never env); preflight now reports
    `approval_required`/`approval_mode`, so agents learn the flow and do
    not guess. The digest gate that lived in the CLI and MCP separately
    moved into `Start` — one gate, one place, with `ZeroGrant()` still
    the exemption that keeps `execute_code` a single call. And the
    approval-screen forgery hole is closed at the source: `Spec.Validate`
    now refuses secret names, `SetEnv`, and `RepoDir` values that cannot
    render safely (control/invisible characters, bidi overrides,
    non-clean paths).
12. ✅ The assist pane — ask Claude to start a process from the UI
    (2026-08-11): `POST /api/sessions/{name}/assist` plus the "Ask Claude
    to start a process" pane on the detail view. The operator describes a
    long-running process in words. The server runs the operator's own
    Claude Code CLI (`claude -p`, stream-json output, the prompt on
    stdin, cwd a fresh temp dir) as a job — one for each session, a 15 m
    timeout as the runaway bound (the newer CLI dropped `--max-turns`),
    and a live transcript on the job record (capped at 500 lines), which
    the job banner renders like each other untrusted string. Claude does
    the work through the runanywhere MCP server: this same binary, loaded
    with `--strict-mcp-config` so no other MCP server loads, a fixed tool
    allowlist (process verbs, exec, reads — the policy-composing tools
    are off the list, and `TestAssistAllowlistIsMCPOnly` pins it),
    built-in host tools disallowed, and `RUNANYWHERE_SESSION_ROOT` in the
    MCP server's env so both surfaces see one root. RunAnywhere stays
    keyless and LLM-free in itself: no API call, no key — the CLI brings
    the operator's own authentication, and with no CLI on PATH the pane
    says so and nothing else changes (`/api/meta` reports
    `assist.available` from a PATH lookup, disk only). Nothing on this
    path can widen a policy: the allowed tools act through the daemon
    under the approved policy, so the route is the one deliberate
    exception to "no exec route" — the `sessions` seam gained no method,
    and the pinned route list grew deliberately. The honest limits are in
    `docs/uiserver.md`: the allowlist is legibility, not the boundary
    (the approved policy is); the MCP server cannot scope tools to one
    session, so the prompt — not a mechanism — says "stay on this
    session"; and the CLI runs as the operator's uid with the operator's
    Claude configuration. Verified end to end against the real CLI
    (2.1.226) with a fixture session. Claude Desktop was considered and
    rejected: it has no programmatic invocation surface; the CLI's `-p`
    mode is exactly that.
13. ✅ Manual process control in the UI (2026-08-16): the Processes panel
    is no longer display-only. Three routes —
    `POST /api/sessions/{name}/processes` (start a new process, or
    restore a recorded one by name),
    `…/processes/{proc}/stop`, `…/processes/{proc}/restart` — as jobs,
    through three new `sessions`-seam methods onto
    `session.StartProcess`/`StopProcess`/`RestartProcess`. The panel got
    per-process start/restart/stop switches and a start-a-new-process
    form (name, guest shell command, optional ready port). A managed
    process is not a grant, which is what makes this the right scope for
    the human's window; the daemon enforces the approved policy and its
    refusals show in the job banner verbatim. Autostart cannot be armed
    from this surface at all: the form does not offer it, the handlers
    never send `ConfirmAutostart`, and start-by-name passes `Autostart`
    nil (`TestProcessStartCannotArmAutostart` pins it — a crafted body
    with autostart fields changes nothing). The route-pinning test grew
    the three patterns, and its banned-words check got one exact-pattern
    exemption, because `…/restart` necessarily carries "start". The seam
    still has no Exec and no file method.
14. ✅ Composing a new sandbox in the UI (2026-08-17): the window can now
    make a box, not only see and control the ones that exist. Three routes
    — `GET /api/new` (the vocabularies plus the first free `box-N`),
    `POST /api/new/preview` (`approval.Make`: the summary, the digest, and
    the `sandbox start` command that boots the same policy from a
    terminal), `POST /api/new/create` (`session.Start` as a job) — plus
    one seam method, `Create`. It is the M4 editor's shape, and it rests
    on the same argument: **what made "no start route" right was never the
    verb but the composer.** An approval screen composed and approved by
    the same party is not an approval — which is true of an agent and
    false of the human at this window, who is typing the hosts in
    themselves. So the ceremony is kept whole rather than the route
    refused: the summary is `Spec.Render()` verbatim, Approve unlocks only
    after the summary is scrolled to its end (the approval pane's rule,
    skipped for a zero-grant policy, which has nothing to read), the apply
    step echoes the digest the preview displayed, and the server
    recomputes it from the spec it is about to boot and refuses a
    mismatch. `Approved` on the way into `session.Start` is that
    recomputed digest — the GUI counterpart of the CLI's TTY y/N, which
    passes the spec's own digest for the same reason. Every refusal
    (invalid name, wildcard host, unknown runtime, a repo dir that is not
    there, a name the machine already has) fires on BOTH routes and before
    anything renders, per the "a refusal belongs before the approval
    screen" invariant. The boot log streams into the job transcript,
    because a first boot downloads the guest image and silence for six
    minutes reads as a hang. Two deliberate limits: no github.com fetch (a
    repo dir is a grant, so it must be a resolved path before the human
    reads it, and the preview route may not touch the network — the CLI
    still fetches and prints the path this form takes), and no name reuse
    (that is `resume` or `update`, each with its own approval story). On a
    machine with `approval.require_gui`, `Create` files the queue record
    and decides it from this window, then `Start` spends it — one human
    action producing both halves, which keeps a GUI-composed start as
    auditable afterwards as an agent-raised one. The route-pinning test
    grew the three patterns; the banned-words list is untouched, because
    none of them carries one.
15. ✅ Agent-led composition in the UI (2026-08-18) — the describe-first
    new-sandbox flow plus policy-change requests from assist runs. The
    operator can now say what they want in words on both composing
    surfaces, and Claude proposes; the human still approves everything,
    through the ceremonies that already existed. The rule that made this
    legitimate was already in the codebase, just implicit: "the human is
    the composer" was never about who types — it is that the composer and
    the approver must be DIFFERENT parties, which an agent-composed +
    human-approved flow satisfies exactly the way the MCP preflight flow
    always has. (a) `POST /api/new/assist` runs the operator's own Claude
    CLI with NO capability surface at all (empty `--strict-mcp-config`,
    built-ins disallowed, no `--allowedTools` — `TestClaudeCLICompose`
    pins the flag shape) and parses one fenced `ra-spec` block into a
    validated draft (`parseSpecDraft`: strict decode, unknown field =
    parse error, name/runtime vocabulary drops become warnings, then
    `Spec.Validate` — the same rules the preview enforces). The draft is
    job-record data (`jobState.Result`) that prefills the M8 form; the
    describe pane is the primary mode when the CLI is on PATH, the manual
    form is one click away, and both end at the unchanged preview/create
    ceremony (verbatim `Render()`, scroll-to-end, server-recomputed
    digest). The compose job runs on the reserved key `"(new)"` — not a
    valid session name, so it can never take a real box's job slot. (b)
    The assist prompt now STATES the session's approved policy
    (`policyFacts`) so Claude plans inside it, and permits one fenced
    `ra-policy-request` block when the policy blocks the instructions:
    reason + additive fields only (hosts, packages, registries, ports,
    secret names). `parsePolicyChangeRequest` validates by building the
    merged spec and running `Spec.Validate` (one gate, no rule drift),
    refuses a request that adds nothing (digest comparison), and the
    result rides the job record as data with the server-computed `merged`
    spec, so the browser holds no merge logic. The card renders under the
    approval pane's rules (labels from the UI, values from the record,
    punycode badge); Reject discards data, Review opens the M4 editor
    prefilled with `merged` — diff, verbatim `RenderUpdate`, recomputed
    `UpdateDigest`, unchanged. A request that fails validation
    is dropped with its reason as a transcript line, parsed from the
    final result text even on a failed run (the report "the policy blocks
    X" arrives WITH the failure). The assist tool allowlist did not grow:
    `sandbox_update`/`preflight_update` stay banned and
    `TestAssistAllowlistIsMCPOnly` still pins it — the request path is
    text, not tools. Verified end to end against the real CLI: a
    description produced a least-privilege draft (python3, requests,
    api.github.com, port 8000, correct refusals of registries/persist)
    that previewed to the exact digest-pinned summary.
16. ✅ The composer drafts the process too, assist becomes a
    conversation, the update ceremony loses its typed name, and process
    reachability is stated where the port is typed (2026-08-26). Four
    changes, each on the UI surface. (a) The describe flow drafts the
    sandbox AND its first process in one go: the `ra-spec` block gained
    an optional `process` field ({name, command, ready_port}), and the
    prompt tells Claude to design the process FIRST and derive the
    policy from what it needs — its packages, its hosts, its port among
    the forwarded ports. `parseSpecDraft` validates the process with the
    create step's own rules (drop + warning on failure; a kept process
    whose port the draft does not forward warns), the draft prefills the
    form's new process fields, and `POST /api/new/create` takes the
    process NEXT TO the ceremony, never inside it: it is not a grant, so
    it is absent from the summary and the digest, shown as its own
    labeled note on the review screen, validated before anything boots,
    and started through `session.StartProcess` in the same create job
    after the boot (autostart never sent). (b) The assist pane is a
    back-and-forth: each run's job record carries an outcome (kind
    `assist`) with a `conversation` id — the CLI's own session id from
    its result event — and the next message sends it back, which the
    runner resumes with `--resume` in the SAME working directory (the
    CLI keys stored conversations by cwd, so a conversation's dir now
    outlives its runs; capped at 8, oldest removed, unknown or
    cross-session ids refused). Every turn carries the same allowlist
    and disallowed built-ins; a follow-up sends a short continuation
    prompt. (c) `POST /api/sessions/{name}/update` dropped
    `confirm_name`: the transition digest already pins the box and the
    change (name + from + to), so the typed name checked nothing the
    digest does not — the edit review's Approve now sits behind the same
    scroll-to-the-end gate as the approval pane and the create review.
    Destroy KEEPS its typed name: a delete has no digest to protect it.
    (d) The answer to "the process runs but Chrome cannot reach it":
    reachability is a property of the approved policy (only
    spec.ForwardPorts, forwarded at boot), and the UI now states that
    fact everywhere the port appears — the Breakdown panel shows each
    forwarded port's LIVE host address from state.forwards as a link
    (the host side can be a fallback port when the guest port was busy
    on the host), a recorded process's ready port shows its link or the
    reason it has none, the start-a-process form warns under the port
    field while the operator types, and both `process start` and create
    jobs write the same note into their transcripts, so agents driving
    the routes see it too.
17. ✅ Fewer clicks in the window, a request memory for Claude, and the
    integration-test story (2026-08-29). Three changes. (a) Progressive
    disclosure in the UI: secondary detail now folds behind small toggle
    buttons — the detail page's verbatim approved summary (the digest
    stays visible; the exact bytes are one click away, unchanged), the
    clone/terminal commands on the detail and review screens, Claude's
    draft explanation, and a boot or process job's transcript (folded to
    its newest line; assist, compose, and every failure stay fully open,
    because there the transcript is the outcome). The describe flow lost
    a screen: a clean compose draft goes STRAIGHT to the review step
    (the browser posts it to `/api/new/preview` itself); "Back to the
    form" keeps every field one click away, a draft with warnings still
    lands in the form first. The bound on all of it is the ceremony
    rule: a summary a human approves — the approval pane, the edit
    review, the create review — never folds and keeps its
    scroll-to-the-end gate. (b) The request memory
    (`internal/uiserver/activity.go`): `<root>/.ui-activity.jsonl` (a
    file, not a directory — the `.ui-token` lesson) remembers every
    finished job and every refused create/update request (digest
    mismatch, validation failure, taken name) as {time, session, verb,
    outcome, error, hint} — no transcripts, no summaries, no secret
    values, best-effort by design, compacted to its newest 200 entries.
    The assist prompt states the session's recent entries and the
    compose prompt the machine-wide ones, labelled as history and never
    instructions, so Claude troubleshoots "the UI would not let me" from
    the record instead of interrogating the operator. It is on disk so
    it survives a UI restart — the failure the operator asks about is
    usually older than the current process. Not approval evidence; the
    queue stays that, outside the session root. (c) The scenario-level
    integration tests, under `tests/integration/` (an options document,
    `docs/integration-testing.md`, existed briefly and was removed once
    both suites were in — the suites' own READMEs carry the run
    instructions now): `tests/integration/behave/` is a working Behave
    scaffold: create a sandbox with a first process through the UI API,
    reach it through the forwarded port, edit the process over the CLI,
    restart it through the UI, destroy it behind the typed-name gate.
    Verified end to end against the real linuxns backend (all three
    scenarios green on a real kernel), and `behave --dry-run` binds
    every step without booting anything. `tests/integration/godog/` is
    the same suite as Go code (godog, a test-only dependency, behind the
    `integration` build tag): it runs the SAME feature file — one
    scenario source, two runners, so they cannot drift — under
    `go test -tags integration ./tests/integration/godog`, and it is the
    suite to wire into CI. Also verified green end to end on the real
    linuxns backend (3 scenarios, 14 steps). The suite's FIRST real run
    found a real bug, which is the argument for it: `readyScript`
    (internal/session/process.go) answered "is anything listening on
    the port" with `ss -ltn || netstat -ltn`, and the linuxns base
    image carries neither — so `--ready-port` failed for every process
    on that backend, reporting "nothing was listening" about servers
    that were listening. The vz guest (an Ubuntu cloud image) has ss,
    which is why nothing had noticed. The script now falls back to
    /proc/net/tcp{,6} with grep alone (the port in uppercase hex, state
    0A), which every Linux guest can answer;
    `TestReadyScriptNeedsOnlyGrep` pins the fallback.
18. ⬜ Windows backend; then prepared base images for each stack,
    memory/disk limits, save/restore, real signing/notarization, and Wasm
    tier exploration.

**Removed (2026-07-23): the `runanywhere.md` manifest and the
manifest-driven `run` flow.** `internal/manifest`, `internal/genmanifest`,
`internal/plan`, `internal/preflight`, `internal/orchestrator`, and the
`run`/`plan`/`validate`/`generate` commands are gone. RunAnywhere no
longer looks for a manifest inside a repo. Sessions are the only
execution surface, and the agent that drives RunAnywhere decides the
build and serve commands itself (through exec); no manifest declares
them. The session spec absorbed the approval-relevant facts of the
manifest (network, secrets, ports, packages). The approval contract
(digest, no-skip) carried over unchanged. Build-failure recovery also
lives with the external assistant that debugs through sessions — there is
no LLM call anywhere in RunAnywhere.

Known gaps inside the completed steps:

- **The provision phase has no firewall at all — on the vz backend.**
  (The linuxns backend closes this: its enforcement point is a host-side
  proxy that exists before the sandbox does, so both phases get the
  police from boot. What follows applies to vz only, and is now the
  clearest case where the two backends disagree about how much of the
  approval screen is real.) `EgressFor(PhaseProvision)` and
  `NetworkPolicy.ProvisionHosts` compute the correct scoped allowlist,
  but nothing applies it: the vz backend applies a ruleset only when it
  sees the first `PhaseRun` command (`Exec` in `vz_darwin.go`). Thus
  toolchain setup and boot-time package installs run with no egress
  limit. A spec that declares only `{runtime: python3, packages:
  [requests]}` renders "Network none — all egress denied" while
  `pip install requests` runs that package's unknown setup code with the
  full internet in reach. `selftest` no longer makes an assertion on this
  — it now grants the provision-phase host explicitly, so the check means
  the same on both backends — but nothing makes the opposite assertion
  either, because on vz it would fail. This is the last place where the
  approval screen promises containment that a backend does not enforce,
  which is exactly the bar that the security-posture section sets. The
  repair is to apply `EgressFor(PhaseProvision)` at the start and apply
  the run policy again at the transition — `nft -f` already replaces the
  ruleset in one step, `applyFirewall` is safe to run again by design,
  and `registry.Provision()` already carries the apt mirrors that the
  nftables bootstrap needs. Persistent environments made the stakes
  higher: nftables rules live in guest memory, so a resume enters this
  window on *every* boot, not once for each environment (it does skip the
  installs themselves when `State.Provisioned` matches, which makes the
  window narrower but does not close it).
- The firewall pins IPs at apply time (CDN rotation in the middle of a
  run gets blocked), IPv4 only, and DNS to the gateway stays open as a
  covert channel — all vz only, all results of enforcement inside the
  guest. The pin hurts most in a durable box, which is exactly the thing
  that stays up long enough for an address to rotate out from under it.
- Wildcard patterns parse in `internal/egress` but `Spec.Validate` and
  the vz renderer refuse them, because a resolve-and-pin firewall cannot
  enforce one. **The linuxns backend can** — that is what the name-aware
  guard that this gap expected turned out to be. Thus the blocker that
  stays is a session-level policy question, not a missing mechanism:
  `Validate` is shared, and a spec whose grants only some backends can
  keep is a worse failure than one that everything refuses. To lift it
  means a decision about what a wildcard means on a host that runs vz.
- The linuxns backend's own limits, in the same spirit: only proxy-aware
  clients reach an approved host (a raw TCP client fails closed); the
  kernel is shared with the host, which is a weaker wall than a VM;
  unprivileged user namespaces and overlayfs (Linux 5.11+) are necessary,
  and Ubuntu 24.04+ blocks the first by default (`Available` names the
  sysctl); and a single mapped uid means an apt package whose maintainer
  script chowns to an other account cannot configure, which is why the
  base image turns apt recommends off. See `docs/sandbox-linuxns.md`.
- One mapped uid also means there is **no boundary inside** a linuxns
  sandbox: each process there is uid 0 with full capabilities over the
  namespace, including over init, whose control descriptor is reachable
  through `/proc/1/fd`. What that gives hostile code is the power to lie
  to the host about a command — to make a false exit status, or to hold
  back output — and nothing more, because each request that the host
  answers is either policy-checked (`dial-out`) or unable to make
  anything wider. Containment holds; result integrity does not. Keep this
  in view, because agents act on results: on this backend, "the tests
  passed" is a claim made from inside the sandbox. To close it needs a
  second mapped uid, which needs `newuidmap`, which is an install.
- Managed processes have no supervision: one that crashes stays down and
  gets the report `exited` (autostart is at the boot level, not the crash
  level). Restart policies with backoff are the clear next step, left out
  until something asks for them. To restart one by hand is
  `process start <session> <name>` with no command, which restores
  everything recorded about it.
- A process's liveness gets a check for one second after launch, so one
  that dies after two gets a "started" report and shows as `exited` on
  the next list. `--ready-port` covers the case that matters — a server
  that has not completed its bind when the agent's first `curl` arrives —
  with a wait of up to 30 s for the port. A readiness *command* would
  cover the rest and is not implemented. Process logs never rotate (they
  append across boots on the guest disk), are not reachable while the box
  is stopped, and a paused box reports its processes as `unknown` —
  suspended is not running and not gone.
- The wait in the exec queue has no limit, and this is intentional: a
  queued command is told immediately what it waits for and then waits,
  because each hard limit either breaks a legitimate long build or is too
  long to mean anything, and both surfaces cancel on their own timeouts.
  If agents turn out to want a failure instead, that is a one-line change
  in `execQueue.acquire`.

See `docs/sandbox-vz.md` for debugging notes on the vz backend, and
`docs/sandbox-linuxns.md` for the Linux one.

### Positioning risks to keep in view

These are not blockers, but they must inform what gets built next. Look
at them again when a step completes.

- **Windows carries the whole thesis, and it is next.** "Installs
  nothing" is the claim that nothing else can match, and Windows is where
  much of the agent-operator population is — yet Hyper-V is absent on
  Home edition, and WSL2 costs a reboot. If the constraint cannot hold
  there, the pitch narrows to developers on Unix. Do a spike before you
  commit to a design: both shipped backends found their real constraints
  (Apple's save/restore refusal, the unprivileged-userns policy on Ubuntu
  24.04) only after something really ran.
- **"Installs nothing" has a second edge on Linux: it can also mean
  "refuses to start".** The macOS backend needs an entitlement that we
  control. The Linux one needs kernel policy that we do not —
  unprivileged user namespaces are off by default on Ubuntu 24.04+, and
  the repair is a sysctl that an administrator runs. That is honest and
  legible (`Available` says exactly what to run), but it is still a door
  that can close on the platform that serves the primary user. Watch
  whether distributions make this tighter.
- **The long tail of builds is what kills tools in this genre.** Vagrant
  did exactly "clone a repo, run one command, get the app running", was
  everywhere for four years, and died to the maintenance cost of
  arbitrary environments. RunAnywhere does not own builds, and this is
  intentional: the assistant that drives it does, through sessions. That
  keeps us keyless and out of the environment-maintenance business, but
  it means the long-tail story is only as good as the session tools that
  the assistant gets (runtimes, package installs, logs, file transfer) —
  judge new session features by whether they help an agent debug repo
  number 500.
- **The isolation primitive becomes a commodity underneath us.** Apple's
  `container` reached 1.0 in June 2026 with VM-per-workload on
  Virtualization.framework, and microsandbox does local microVMs through
  libkrun. Neither is a competitor (both want OCI images and target
  developers), but `internal/sandbox/vz` must stay behind the
  `sandbox.Backend` seam exactly so that it can be replaced if our own
  boot path stops paying for its maintenance.

## Codebase guide

### The flow of a session

`cmd/runanywhere/main.go` dispatches; `sandboxcmd.go` holds the session
CLI; `mcpcmd.go` serves the same surface over MCP; `secretcmd.go` is the
`secret set` command that fills the keychain.

1. `internal/fetch` — only when the target is a github.com URL: it
   resolves the URL to a local cache directory through tarball download
   and extraction (no git dependency, and this is intentional). Local
   directories are used in place. `fetch.Download` erases the destination
   on a new fetch, so nothing durable belongs in a fetched checkout.
2. `internal/session` — `Spec` (the policy), `Spec.Render()` (the
   approval screen), `Spec.Digest()` (what `--approved` checks), `Start`
   (spawns the detached daemon), `RunDaemon` (boots the VM, provisions
   the runtime through `internal/toolchain`, installs the approved
   packages, forwards the ports, then serves the socket protocol: exec /
   install / file ops / stop).
3. `internal/toolchain` — runtime requests → fixed setup commands and
   environment, and package lists → validated package-manager install
   commands. `internal/capability` — named capabilities (`email-gmail`) →
   the scoped egress hosts and the secret names that they grant; the Spec
   folds the expansion into `EffectiveHosts`/`EffectiveSecretNames`,
   which is what reaches the firewall and the secret injection.
   `internal/egress` — the policy language (hostname canonicalization,
   pattern matching, `Policy.Merge`), with no I/O and no knowledge of
   where enforcement happens, so the allowlist that a human approved, the
   digest that locks it, and the check for each connection can never
   disagree. `internal/egress/registry` — the host tables behind the
   registry grant and behind toolchain provisioning.
4. `internal/secrets` — keychain storage for each app. Sessions resolve
   the values with `session.ResolveSecrets` (keychain, then environment —
   never a prompt) and give them to the daemon through its process
   environment.
5. `internal/sandbox` — `ForHost()` (select.go) returns the backend
   registered for this GOOS; the `init` of `main.go` registers `vz.New`
   for darwin and `linuxns.New` for linux. The seam is
   `Backend`/`Instance`/`Spec`/`Command` in sandbox.go — the session
   layer never touches a hypervisor directly, and the two shipped
   backends share no primitive, which is the real test of the seam.
   `main.go` also dispatches `linuxns.InitArg` before each other
   argument: that is the Linux backend that runs this binary again as a
   sandbox's init, not a subcommand.
6. `internal/mcpserver` — the session surface as MCP tools over stdio
   (`preflight`, `sandbox_start/exec/…`, `install_packages`,
   `execute_code`), the digest enforced on the server side, and
   request/tool-call logging to stderr or `--log-file`.

### The macOS backend (`internal/sandbox/vz`)

The boot sequence is in the package comment of vz.go: an Ubuntu cloud
image downloaded once and converted qcow2→raw in pure Go (image.go), APFS
copy-on-write clones for each instance (clonefile_darwin.go), a cloud-init
NoCloud seed ISO for the user and the virtio-fs mounts (cloudinit.go),
the guest IP found in the macOS DHCP lease table by MAC (leases.go), exec
and port forwarding over SSH (sshutil.go). firewall.go generates the
deny-by-default nftables script that the backend applies inside the guest
on the first `PhaseRun` command, from `NetworkPolicy.EgressFor(PhaseRun)`.
It refuses wildcard patterns and does not drop them without a message,
because it pins resolved addresses. The files are split with
`//go:build darwin` plus stubs (vz_stub.go, clonefile_other.go), so the
package compiles on each platform.

### The Linux backend (`internal/sandbox/linuxns`)

The full walkthrough is in the package comment of linuxns.go and in
`docs/sandbox-linuxns.md`. The shape: `rootfs.go` + `rootfs_linux.go`
fetch, verify, and prepare the shared Ubuntu base tree (the preparation
runs *inside a sandbox of this backend*, which is also the first thing
that a fresh machine exercises); `backend_linux.go` forks the init into
new namespaces and owns the host side — the phase latch, the egress
decision (`dialOut`, `guardEgressAddress`), the lifecycle;
`init_linux.go` is what runs as pid 1 inside; `mount_linux.go` builds the
root and pivots into it; `proto.go` + `conn_unix.go` are the control
protocol and its descriptor passing; `proxy.go` is the HTTP/SOCKS5
listener in the sandbox; `script.go` and `forward.go` are shared
plumbing.

Everything except the four `_linux.go` files is portable, with unit
tests on any platform (`stub_other.go` keeps the package in a state that
compiles on other platforms). This is intentional: the proxy protocol
parsing, the descriptor-passing protocol, and the tarball extraction are
where the interesting bugs live, and none of them need a Linux kernel to
be wrong.

### Invariants to keep when you change things

- `sandbox.Spec` comes fully from the human-approved session spec.
  Backends must never make it wider. `Spec.StateDir` is the one field
  that is a *location* and not a policy — it says where a persistent
  instance lives, never what it may touch, and a backend must read no
  grant out of it.
- Session liveness is the daemon's `flock` on `daemon.lock`
  (`internal/session/liveness.go`), never the recorded pid. A pid means
  something only inside the boot that assigned it, so after a host
  restart it can belong to an unrelated process — and an environment that
  incorrectly reports that it runs refuses to resume and cannot be
  stopped, which for a persistent box strands the user's data. The kernel
  drops the lock however the daemon dies, and locks never survive a
  reboot, so pid reuse and restarts are both correct by construction.
  Keep it that way: a new liveness check must ask the lock, not the pid.
- A managed process's liveness follows the same rule, one level down: the
  daemon never reports that a process runs because it remembers a pid.
  It asks the guest, and the pid it asks about lives in `/dev/shm` — a
  tmpfs, so it cannot survive a reboot — and the probe also checks that
  the pid is still a session leader under its own number, so a recycled
  pid is harmless. A new process status must be a guest-side probe with
  the scope of the current boot, never a number compared across one.
- A managed process is not a grant, and must not become one: it runs the
  commands that an exec could already run under the approved policy, so
  nothing about it belongs in `ZeroGrant`, `Digest`, or the grant lines
  of `Render`. The one setting that comes close — to turn autostart on
  for a persistent environment — has its gate in the **daemon**
  (`checkAutostart`), not in the CLI and the MCP server separately. A
  socket client is a socket client, and two copies of a check is how one
  of them becomes weaker. Each future per-process setting that a human
  must be asked about goes there too. What autostart *did* change is what
  a line on the approval screen means — a persistent environment can now
  get work that runs on each boot — so `Render` says so, and autostart
  stays opt-in for each process. Keep both halves: the moment a process
  could reach something that the session's policy does not already
  permit, it becomes a grant and needs the full checklist below.
- Opt-in governs how autostart is turned ON, and nothing else may turn it
  off without a message. A `start` on a process that the session already
  records is a switch, not a description: it restores the recorded
  command, `ReadyPort`, **and** `Autostart`, and only an explicit false
  clears it. That is why the argument is a `*bool` from
  `request.Autostart` up through `session.StartProcess` to the CLI's
  `fs.Visit` check and MCP's pointer field — for a bool, "not passed" and
  "passed as false" are one value, and a read of the flag at face value
  (fixed 2026-07-29) meant that an agent that restarted a crashed server
  by name silently turned off the replay that a human had been asked
  about. Each future per-process setting that a human is asked about
  inherits this shape.
- A paused sandbox carries no traffic, and a resumed one is usable again.
  Both are backend obligations (`sandbox.Instance`), because the thing at
  risk lives below the session layer: the daemon protects exec, install,
  and each process op against a paused guest, but a **forwarded port is
  not its to protect** — the backend serves it, and it is the one part of
  a paused box that the outside can still reach. Whatever a backend uses
  to reach the guest, to pass those bytes through writes into something
  that cannot answer, and the connection that dies is the one that each
  exec and probe also rides. Equally, nothing above the seam makes an
  instance again: for the session layer a resume *is* the whole repair,
  so a backend that returns a live VM it can no longer reach has reported
  success for a box that nothing can use. Keep both halves — a gate that
  refuses without a teardown of the listener (the host address must
  survive the pause), and a resume that rebuilds what the pause cost.
- An exec ends when its foreground command does. Backends must take that
  from the guest's exit status, never from the close of the output
  stream: a process that the command leaves behind gets the channel's
  pipes, and if EOF defines completion, a detached process has the power
  to jam the session's exec queue for as long as it lives — which is
  exactly what a background `uv run` server used to do. Everything
  long-lived belongs in a managed process, not in an exec that will
  quietly never return.
- A command line built from argv goes through `session.ShellCommand`
  (`internal/session/shell.go`), never `strings.Join(words, " ")`. The
  protocol carries one string because that is what the guest shell runs,
  and MCP's `command` argument is already one — but a CLI gets a real
  argv, and a flat join does not refuse the command, it silently runs a
  *different* one: `bash -c 'echo one; echo two'` becomes the line
  `bash -c echo one; echo two`, which the shell reads as `bash -c echo`
  with `$0="one"`. Both CLI call sites did this until 2026-07-29, which
  is also why the README's own `python3 -c 'print(40+2)'` example was a
  guest syntax error. The quote logic is implemented exactly once
  (`shQuote`, shared with the process scripts): a second copy is how one
  caller becomes weaker than an other. Words after `--` are argv; shell
  syntax means `sh -c '…'`.
- Durable guest state is bound to the digest that created it. A
  persistent environment records its approved digest in `state.json`, and
  `claim` (launch.go) refuses each start whose spec digests differently —
  the whole point is that state written under one approved policy must
  never go to a session approved under an other. `Persist` is thus in the
  digest payload too, so a drop of it is a mismatch and not a silent
  delete: only `sandbox destroy` ever removes a durable environment.
- **`session.Update` is the only thing that may re-bind that disk, and
  the `updating` flag through `claim` is the only way it does.** Keep
  both halves of why it is safe: a human approved *this specific
  transition* (the digest covers session name + from + to, so it cannot
  be used again against an other box or a box that has since moved), and
  the summary they saw stated what is carried across, not only what the
  destination policy permits. An update that skipped either one would be
  exactly the escalation that `claim` exists to refuse, with a verb on
  it. Corollaries, so nobody derives them again: never remove approval
  for an update (one that makes the policy narrower still carries old
  state into a new policy, and a zero-grant destination is not a
  zero-grant *move*); never let an update turn `Persist` off
  (`checkUpdatable`), or `update` becomes a second `destroy` that deletes
  a disk without a statement; and write the new digest to `state.json`
  before the boot, so each later boot is checked against what really got
  approval.
- A refusal belongs before the approval screen, not only before the
  apply. `session.CheckUpdatable` is exported for exactly that: each
  surface calls it as soon as it knows the target and the new policy,
  because a summary shown for a change that cannot happen has already
  spent the human's attention — and in the one case there is, it spends
  that attention on a screen that says the opposite of what the edit
  would do. `Update` checks again, because the guarantee belongs to the
  operation, not to whoever asked for it.
- An edit changes only what the caller mentioned. Both surfaces must keep
  "not passed" and "passed as the zero value" apart — `flag.Visit` on the
  CLI (`specFlagSet.apply`), key presence in the raw JSON over MCP
  (`plannedUpdate`) — for the same reason that `Autostart` is a `*bool`:
  an edit that reset the fields not mentioned would remove grants by
  omission, and an omission is the one change that an approval screen
  cannot show. A repeatable flag that empties a list must show in its
  clearing form (`--pkg=`), and a cleared list must be nil and not an
  empty slice, because the digest is JSON and `null` is not `[]`.
- `Command.Phase` — not a grant for each command — selects which of the
  host sets of the approved `NetworkPolicy` a command runs under. The
  session daemon sets `PhaseProvision` on toolchain and boot-install
  steps and `PhaseRun` on everything that an agent asks for (including
  installs in the middle of a session, which need no extra reach: a
  registries-approved session already has the registry hosts in its
  run-phase allowlist). Backends must take rules from
  `NetworkPolicy.EgressFor(phase)` and not read the fields directly —
  that is the single place where the phase→hosts map lives, and what
  keeps "backends never make the spec wider" mechanically true. The vz
  lockdown goes one way: after `PhaseRun` latches it, nothing lifts it
  for the life of the instance.
- Packages are a grant: agent-proposed package lists must stay in the
  approval summary and the digest, and the only agent input that reaches
  an install command line is a package name that passed
  `toolchain.ValidatePackages`. When packages are declared, the digest
  also folds in the runtime's package manager (pip/npm/gem), so an
  approved `pip install requests` cannot start as `npm install requests`
  (a different package) under the same digest — the runtime is otherwise
  not in the digest.
- Capabilities are a grant: a named capability (`internal/capability`)
  expands into egress hosts and secret names, and that expansion is the
  ONLY path by which it reaches enforcement — through
  `Spec.EffectiveHosts` / `EffectiveSecretNames`, never a
  capability-specific backend hole. It must stay in `ZeroGrant` (so
  `execute_code` can never get one), in the approval summary, and in the
  digest (by name AND by expansion, so a change to what a capability
  grants causes a new approval). To add a grant type means a change to
  all of Spec/Validate/ZeroGrant/Digest/Render plus both input surfaces
  (CLI `specFlags`, MCP `specArgs`) in step — plus the two places that
  *describe* the grant set in prose and drift silently, because no test
  reads them: `sandboxUsage` in `cmd/runanywhere/sandboxcmd.go` (its
  zero-grant sentence and its policy-flag list) and the `use-runanywhere`
  skill. A grant type now also has to survive an *edit*:
  `specFlagSet.apply` (CLI) and `plannedUpdate` (MCP) each need a line
  for it, or `sandbox update` will silently drop it from each spec that
  it touches, and `DiffSpecs` needs one too, or the change will not show
  on the screen that approves it. `TestUpdateCommandRoundTrip` is the
  guard, and new fields belong in its table. Capabilities shipped without
  either one, so the skill told agents that a `--capability` session was
  zero-grant and needed no approval, and the usage text still described
  the pre-scoping `--registries`. A grant that an agent never learns
  about is a grant that it will not put in front of a human. `Persist`
  followed the same checklist, and added one more place to check: a grant
  that changes what an *existing* line on the approval screen means
  (persistence makes "removed with the session" and "stops by itself"
  false) has to edit those lines too, not only append its own. And one
  more place, which is code and not prose: `makeSessionPreflight` builds
  again the `sandbox start` command that a human gets, so a field that is
  absent there prints a command that boots a *different* session than the
  one just approved.
- The printed start command must boot the session that the summary
  described. `makeSessionPreflight` is not a convenience — it is the
  other half of the approval screen, and it must carry each flag that can
  change what `Render()` says or what `Digest()` covers, not only the
  grants. Both halves have broken (fixed 2026-07-29): a drop of `--idle`
  printed a command that stops itself after 30 m under a summary that
  read "no timeout", and a drop of `--setenv` — not a grant, absent from
  `ZeroGrant`, but *in* the digest — printed a command with an
  `--approved` value that its own flags could not produce, so `start`
  refused it. The command is built as an argv and rendered through
  `session.ShellCommand`, because a repo directory or a `--setenv` value
  can contain spaces, and a command that cannot be pasted is the same
  defect in a different costume. `TestStartCommandRoundTrip`
  (`cmd/runanywhere/sandboxcmd_test.go`) parses the printed command back
  through the real flag parsing and makes sure that the result spec's
  `Render()` and `Digest()` match what got approval; keep new spec fields
  in that table. MCP needs none of this — its `preflight` returns
  `Render()` plus the digest, and the agent sends its own arguments
  again, so there is no reconstruction that can drift.
  `makeSessionUpdate` is the same contract for `sandbox update`, with one
  extra trap: its command is a *delta*, so a flag that it forgets does
  not only get a default — it keeps the box's existing value in place,
  under a summary that said the value changed.
- The digest is a function of the *grants*, never of their spelling. Each
  grant expressed as a name becomes canonical in `Validate` **in place**
  (so Render and the preflight flag list show what the digest covers) AND
  again inside `Digest` (so a spec built in code — a test, a future
  caller — cannot produce a digest that disagrees with the one a human
  approved): `egress.NewPolicy(...).Hosts()` for `AllowHosts`,
  `capability.Canonical` for `Capabilities`. Keep both halves when you
  add a name-shaped grant — case, order, and repeats must all fold to one
  form, or a human gets asked to approve again a session that changed in
  no way, which is how digest mismatches stop meaning anything.
  Canonicalizers must return nil for an empty input, so a spec that never
  used the field keeps its digest.
- Secret values exist only in memory and as sandbox environment
  variables: never on disk, never in argv, never in the repo directory,
  never in MCP tool traffic (names only).
- Toolchain state (venvs, caches, npm prefixes) goes on the guest's own
  disk through the runtime `Env`, not the shared /app mount — heavy
  small-file IO over Apple's virtio-fs is slow and not reliable. This is
  also why a persistent environment carries its toolchain across a
  resume: the guest disk is what persists, so anything parked on the /app
  mount instead would be the only thing that did not. Managed-process
  logs follow the same rule and for the same reasons, plus one more: a
  process's output belongs to the box, not to the user's repo.
- The workspace always mounts at `/app` in the guest
  (`session.GuestAppDir`, mirrored by the vz backend's constant).
- Session file ops never reach outside the workspace mount (safe against
  symlink escapes, 8 MB limit).
- The UI dials a session's socket only on an explicit user action — the
  route table in `docs/uiserver.md` (its `source: disk|daemon` column) is
  the contract. Everything that the list and detail views poll gets its
  answer from disk and the daemon's flock (`session.InfoFor`), so a UI
  that stays open is invisible to each idle timer; the M0c
  op-classification is what makes even an explicit probe cost nothing. A
  new UI route that contacts a daemon is a POST, goes in that table, and
  gets a reason why a prefetch cannot start it.
- The UI may compose a policy only where **the composer and the approver
  are different parties**, and never without the ceremony. That is the
  rule behind the editor, the new-sandbox form, and (M9) the agent-led
  paths, and it is what "no start route" really meant: an approval screen
  composed and approved by the same party is not an approval — true of an
  agent that approves its own spec, and true of a rubber stamp. The human
  composing for their own approval is fine (the editor, the form);
  Claude composing for the HUMAN's approval is fine (the describe pane,
  policy-change requests) — the same relation the MCP preflight flow
  always had. So a composing route in the UI keeps all of:
  `Render()`/`RenderUpdate()` shown verbatim, a digest that the SERVER
  recomputes from the spec it is about to apply and refuses on a
  mismatch, and each refusal placed before the summary is rendered. An
  agent proposal adds two obligations: it is DATA on a job record that
  prefills a form (nothing applies it — `parseSpecDraft` and
  `parsePolicyChangeRequest` validate with the same `Spec.Validate` the
  ceremony uses, and the change request's `merged` spec is computed
  server-side), and the proposing run gets no policy-composing tools
  (compose has no tools at all; assist's allowlist is unchanged and
  pinned). What must never appear is a route through which anyone but
  the person at the window APPROVES — an auto-approved draft, a request
  applied without the edit ceremony, or a summary re-worded between
  validation and approval.
- The loopback UI server has authentication and an origin check, or it is
  a remote-destroy button — and **loopback is not a permission
  boundary**: each uid on the machine can connect, and TCP has no peer
  credential. The bearer token is the only boundary; it lives in a header
  and a 0600 file, never a URL, never a cookie. `New` refuses
  non-loopback addresses before a listener exists, and there is no flag
  to change that.
- The UI's assist and compose routes stay keyless: they run the
  operator's own Claude Code CLI and never call a model API. Claude's one
  capability surface on the assist path is the runanywhere MCP server
  with the pinned tool allowlist (`assistAllowedTools` in
  `internal/uiserver/assist.go`) — never a built-in host tool, never a
  policy-composing or approval tool; the compose path (M9) gets NO tools
  at all (empty strict MCP config, built-ins disallowed). The allowlist
  is legibility, not the boundary (the approved policy is), but to grow
  it is a decision with a review, not a convenience:
  `TestAssistAllowlistIsMCPOnly` pins it, and the prompt on stdin — not
  argv — is part of the contract. Policy-change requests did not touch
  the allowlist: they are text in the final message, parsed and validated
  server-side, and only the human's edit ceremony applies them.
- The policy that a UI shows is `Spec.Render()` exactly as rendered,
  because a re-worded rendering is a second source of truth for the
  approval screen — the bug class that the digest exists to close.
  Structured views may sit next to the exact bytes, never in place of
  them; the same rule applies to `RenderUpdate` on the edit screen.
- An approval record is **evidence of human presence, never proof**: the
  agent runs as the same OS user as the queue, so each process that user
  runs can forge a record, and no software-only signature repairs that.
  Keep the honest words in each surface and document; keep the queue out
  of the session root (which the agent can set); keep enforcement in a
  config file (never env, which the agent's harness controls); and keep
  `Consume` comparing the summary bytes as well as the digest — digest
  equality alone opens the makeSessionPreflight bug class again. The
  digest gate itself lives in `session.Start` — one gate, one place; do
  not grow a second copy in a surface.
- `execute_code` only ever runs in a zero-grant session — that is what
  lets it auto-start with no approval. It must verify this on *every*
  path: when it uses an existing `exec-<runtime>` session again, it
  checks `state.Spec.ZeroGrant()` again and refuses a session that
  something else claimed with a grant, not only when it boots a new one.
  To keep each new grant in `ZeroGrant` is what makes this hold
  automatically — persistence included, so `execute_code` can never end
  up in a durable box.

The per-package documents live in `docs/` (one markdown file for each
internal package, plus an index). Keep them current when a package's
surface or invariants change.

### Building, testing, verifying

- `go test ./...` and `go vet ./...` run everywhere with no entitlement —
  the unit tests use `internal/sandbox/sandboxtest` (the fake backend in
  memory) and pure-logic tests in each package. All green as of
  2026-07-30.
- Everything that touches the real VM path needs `./scripts/build.sh`
  (go build + codesign with `build/vz.entitlements`), then
  `./runanywhere selftest` — the backend's end-to-end acceptance test:
  boot, exec, repo mount, and all three egress-policy cases. The first
  run downloads a base image of about 600 MB (kept in the cache).
- `selftest` does not depend on the backend and is the acceptance test
  for the Linux backend too — no entitlement, no signing, only `go build`
  and a run on a Linux host (the first run downloads and prepares a base
  rootfs of about 30 MB). Both backends pass it as of 2026-07-30. Note
  what it asserts about phases: the spec grants a provision-only host, so
  the provision-phase check means the same on a backend that firewalls
  provisioning and on one that does not. The persistence check asks for a
  state directory that is not empty, and does not name an artifact,
  because durable state is a disk image on one backend and a directory
  layer on the other.
- To cross-check the Linux backend from a Mac: `GOOS=linux GOARCH=… go
  build` and run it in a Linux VM that you already have (a
  `podman machine` is sufficient — it is a real kernel, and `su - core`
  gives you the unprivileged path and not root's). Watch for hosts that
  your network blocks: `selftest` hard-codes `example.com` as its
  allowlisted host, and a network that resets it will fail the run for
  reasons that have nothing to do with the sandbox — make sure the host
  can reach it before you believe the failure.
- `./scripts/install.sh` puts the repo's binary on the PATH
  (`/usr/local/bin/runanywhere`, or `--prefix DIR`). It builds again with
  `build.sh` first (`--no-build` to skip), swaps in one step through a
  temporary name, so a running process never gets its file rewritten
  under itself, and verifies that the *installed* file still carries the
  virtualization entitlement — an unsigned or old binary in place of a
  signed one is a vz backend that dies at boot, so the check belongs
  after the copy, not before it. It also warns when sessions run (their
  daemons keep the old binary until a restart) and when any *other*
  `runanywhere` sits on PATH — each one of them, not only the first hit,
  because PATH order is not a property of the machine but of the shell: a
  `~/.zshrc` that puts `~/.local/bin` first (the `env` script of uv does)
  puts it before `/usr/local/bin` in a fresh login shell while it stays
  behind in the shell that runs the installer, so `command -v` alone
  reports the winner *here* and says nothing about the copy that wins
  *there* (fixed 2026-07-30, after an old install hid a fresh one for two
  days). It also says so when the install prefix is not on PATH at all.
- Debugging the VM: `RUNANYWHERE_DEBUG_KEEP=1` keeps instance state
  directories; the hidden `runanywhere debugvm <dir>` gives an
  interactive exec loop (details in the Debugging section of
  `docs/sandbox-vz.md`).
- Releases: a push of a `v*` tag runs `.github/workflows/release.yml` —
  vet and test, then prepared binaries for darwin arm64/amd64 (cgo,
  codesigned with the vz entitlement on a macOS runner) and static linux
  amd64/arm64, tarballs plus SHA256SUMS published as a GitHub release.
  `main.version` is a `var` stamped with `-ldflags`. macOS signing is
  ad-hoc until the Developer ID / notarization repo secrets in the
  workflow header are set; until then, binaries downloaded with a browser
  hit Gatekeeper quarantine (curl installs are not affected — the README
  Install section covers this).

## Working conventions

- Never add a runtime dependency (Python, Node, and so on) in RunAnywhere
  itself — one static Go binary, always. Runtimes exist only inside the
  guest, provisioned by `internal/toolchain`.
- The UI frontend is hand-written plain files under
  `internal/uiserver/assets`, shipped with `go:embed` — no JS toolchain,
  no bundler, no `node_modules`, ever. The binary is the trust artifact,
  and the JS that ships is the JS that a reviewer reads; it is also what
  makes the no-unsafe-inline CSP possible. `innerHTML` is not permitted
  (a test greps for it); the DOM is built with
  `createElement`/`textContent`.
- Prefer boring, auditable dependencies; this tool asks users to trust it
  with code execution.
- Judge each feature against the primary user: an agent that drives the
  CLI/MCP surface for an operator. Ergonomics belong to the agent;
  approval belongs to the human. A feature that serves neither one is out
  of scope.
- Build with `scripts/build.sh`, not bare `go build` — the binary must
  have a codesign with the virtualization entitlement
  (`build/vz.entitlements`), or the vz backend will not start.
- A Stop hook (`.claude/hooks/remind-claude-md.sh`) blocks the end of a
  Claude session once, when source files are newer than CLAUDE.md. Update
  the sections that are out of date (this status list, the `docs/`
  package documents). If nothing is out of date, run
  `command touch CLAUDE.md` to clear the check (always use the `command`
  prefix: this machine's zsh profile defines a `touch` function that
  connects to a remote host with SSH).
- You must use ASD-STE100 Simplified Technical English when writing
  documentation and conversing with me
