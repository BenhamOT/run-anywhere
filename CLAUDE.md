# RunAnywhere

## What this project is

An open source tool that empowers AI agents to run code locally on the user's machine, safely. An agent (Claude Code, Codex, any MCP client) gets an ephemeral VM sandbox with deny-by-default network egress and no host filesystem access beyond what a human approved: `execute_code` for zero-grant snippets, and persistent sessions for build/test/debug loops on a repo — point one at a GitHub URL or a local dir, declare the runtime and packages the work needs, and iterate inside the VM. The same binary works for a human at a terminal.

**One-line pitch:** "the sandbox your agent runs code in — locally, on your machine, with nothing else on it touched."

**Motivation:** AI assistants made it trivial to produce code and no easier to trust it. There is now far more code worth running than there is code worth trusting, and no local tool closes that gap without asking the user to install a container stack first.

**Hard constraint that shapes everything:** the user installs NOTHING except RunAnywhere itself. No Docker, no WSL2 pre-install, no runtimes. RunAnywhere must bundle or bootstrap its own isolation layer on every platform. This is the one thing nothing else in the space does, so it is non-negotiable — and it is hardest to honour on Windows, which is exactly where the risk sits.

**The primary user is an AI coding agent executing code on its operator's machine.** "Clone this repo and run it", "write a script and run it", "does this project's test suite pass" — today all of that happens unsandboxed, on a laptop, with real credentials in the environment. There is no good local answer: the funded competition (E2B, Daytona, Modal, Cloudflare Dynamic Workers) is cloud-first and billed per second. Local-first + zero-install + declarative egress + keychain-scoped secrets is unoccupied ground. This user also solves our distribution problem — their agent installs RunAnywhere because its operator said so, instead of a stranger being asked to trust an unfamiliar binary. The human operator appears in exactly one place: approval. Everything else is designed to be driven non-interactively by the agent, and every command has to fail with an error an agent can act on.

**What this means for design decisions:** the pre-flight approval screen and the deny-by-default egress policy are the product, not safety hygiene bolted onto a convenience tool. Convenience is the axis where cloud sandboxes and hosted links beat us; containment and legibility are the axis where nothing else competes. When a feature trades a legible security story for a smoother experience, the security story wins.

## The session model (the product surface)

A session is a **fixed, human-approved policy** (`session.Spec`) plus one VM held by a background daemon. The spec declares everything the sandboxed code will ever be able to touch:

- **repo dir** — a local checkout (or a fetched GitHub URL) mounted read-write at `/app`; absent, a private scratch workspace that dies with the session
- **runtime** — a toolchain provisioned at boot (`python3`, `python+uv`, `node`, `go`, `rust`, `ruby`, `bash`); grants no capability, so it is not part of the approval digest
- **packages** — dependencies the agent proposes; installed at boot by the runtime's package manager (pip, npm, gem) with provision-phase egress. Agent-chosen code entering the guest IS a grant: the list rides the approval summary and the digest
- **network** — egress allowlist (deny-by-default), and/or `--registries`, which grants the runtime's package registries (pypi/npmjs/rubygems — `internal/egress/registry`) for the whole session. Both the flag and its expansion ride the summary and the digest, and the deny-by-default firewall stays on either way
- **persistence** — `--persist` keeps the environment's guest disk when it stops, so `sandbox resume` re-attaches to the same box instead of booting a fresh one. It widens nothing the session can reach, but it leaves a durable VM on the machine that outlives the human's attention, so it is a grant: summary, digest, and non-zero-grant. The disk is bound to that digest — only the approved policy can re-attach; `sandbox destroy` is the only thing that deletes it
- **secrets** — names only; values resolved from the OS keychain / environment, injected as env vars, never on disk or argv
- **ports** — guest ports forwarded to localhost
- plus operational knobs (idle timeout, max-age lifetime cap) that grant nothing

Alongside these are lifecycle verbs that grant nothing: `pause`/`resume` (suspend the guest and bring it back — `resume` also boots a stopped persistent environment, re-using the spec it already recorded), `stop` (removes an ephemeral session, parks a persistent one), and `destroy` (the only thing that deletes a durable environment).

One verb does the opposite and is the exception that proves the rule: **`update`** (MCP `preflight_update` / `sandbox_update`) moves an existing box onto a *newly approved* policy and restarts it under that policy. A policy is fixed for the life of a boot, not of an environment — so an edit is a fresh approval plus a fresh instance, never a mutation of a running one. Only the fields passed change (an edit that reset the rest would revoke by omission), approval is never waived (even a narrowing update re-binds a disk written under the old policy), the approval token is a digest of the *transition* rather than of the destination, and dropping `--persist` is refused because that would delete a disk only `destroy` may.

**Managed processes** are the other half of the surface, and grant nothing either: an `exec` runs a command and waits for it to end, while `sandbox process start|stop|list|logs` (MCP: `start_process` / `stop_process` / `list_processes` / `process_logs`) is for the work that is *supposed* to keep running — a dev server, a worker. A process gets a name, its own log inside the guest, a status probed from the guest rather than remembered, and an off switch; it stays out of the exec queue, and a session with one running does not idle out. It runs the commands an exec could already run under the same approved policy, so it is absent from `ZeroGrant`/`Digest`/`Render`'s grant lines — the one exception being `--autostart` (replay on every boot of a `--persist` environment), which is opt-in per process, named on a persistent environment's approval screen, logged by name on every boot that replays it, and — since 2026-08-05 — gated on an explicit `--confirm-autostart` / `confirm_autostart` when it is switched ON for such an environment, enforced in the daemon so no surface can be the weak one. `process edit` changes what a process is (command, ready port, autostart) without touching what is running, and `process restart` is the apply step — also the answer to "the code changed but the server is still the old one".

Approval has two forms, same facts: the interactive TTY prompt on `sandbox start`, or the agent path — `sandbox preflight [--json]` emits the summary + a spec digest, a human approves in the agent's conversation, and `start --approved=<digest>` refuses on drift. A **zero-grant** spec (nothing granted at all) starts with no ceremony — that is what makes `execute_code` a single tool call. `confirm` hard-fails on non-TTY stdin; there is no approval-skipping flag. Once running, no exec can widen the policy; mid-session package installs (`sandbox install` / `install_packages`) are permitted only when the approved policy already allows registries.

## Security posture

This is the headline feature, not a footnote. A user who wanted convenience alone has cheaper options; the reason to reach for RunAnywhere is that it will run code you have not read.

- Untrusted code + agent-proposed specs = treat every repo and every agent request as potentially adversarial toward the human's machine and toward the approval flow.
- Strict, legible sandbox policy: no host filesystem access except the approved repo dir; runtime network deny-by-default except the approved allowlist. Install egress is approved explicitly — boot-time package installs, or session-wide via `--registries`, which expands to that runtime's registry hosts rather than switching the firewall off. Note the remaining hole: the provision phase itself is not yet firewalled (see the known gap).
- **Pre-flight approval screen** before anything runs — a human-readable summary ("This session wants: your repo mounted at /app, packages requests and numpy via pip, network access to api.anthropic.com, your ANTHROPIC_API_KEY") with a digest that start refuses to boot without.
- Secrets live in the OS keychain (`runanywhere secret set` stores them there, reading the value from stdin so it never touches argv), injected as env vars at launch, scoped per-app.
- Agent-supplied package names pass a strict character-set validator and are quoted into RunAnywhere-authored install commands — no flag smuggling, no shell syntax.

## Build order and current status (updated 2026-08-09)

The project is a working end-to-end agent sandbox on macOS and Linux. The per-package docs in `docs/` are the detailed source of truth — keep them current alongside this summary (the README deliberately carries no status section).

1. ✅ Sandbox backend interface + macOS backend — `internal/sandbox` (backend
   seam + in-memory fake) and `internal/sandbox/vz`: a real Linux VM on Apple
   Virtualization.framework (Ubuntu cloud image, APFS-cloned disks,
   cloud-init, virtio-fs mounts, exec + port forwarding over SSH), plus
   deny-by-default nftables egress enforcement in the run phase.
   `runanywhere selftest` is the backend's e2e acceptance test and passes.
2. ✅ The agent-execution surface (2026-07-21/22): persistent sandbox
   sessions (`internal/session` — a detached daemon per session behind a
   unix-socket JSON protocol, digest-checked approval, zero-grant fast
   path, repo-optional scratch workspaces, workspace-scoped file transfer
   with an 8 MB cap, idle/max-age lifecycle), the MCP server
   (`internal/mcpserver`, `runanywhere mcp`, digest enforced server-side,
   `execute_code` as the code-interpreter shape), secrets (macOS keychain +
   env injection, `internal/secrets`), GitHub fetch without git
   (`internal/fetch`), and the `use-runanywhere` Claude Code skill
   (`.claude/skills/use-runanywhere/SKILL.md`).
3. ✅ Language/package expansion + proposed installs (2026-07-23):
   `internal/toolchain` now provisions python3, python+uv, node, go, rust,
   ruby, and bash, and maps package installs per runtime (pip/npm/gem)
   behind a validated package-name alphabet. `Spec.Packages` lets an agent
   propose dependencies that ride the approval summary and digest and
   install at boot; `sandbox install` / `install_packages` cover
   mid-session installs in registries-approved sessions. The MCP server
   logs every request/tool call (stderr by default, `--log-file` for a
   durable audit trail). `sandbox preflight`/`start` and the MCP
   `repo_dir` argument accept a github.com URL directly.
4. ✅ Capability-scoped agent environments — thin vertical slice
   (2026-07-27): the first step of the "Docker Desktop for agents" pivot,
   toward isolated boxes an agent runs *inside* (not just code sent in).
   `internal/capability` maps a named capability (`email-gmail`,
   `llm-anthropic`) to a scoped egress allowlist + the secret names its
   connector reads; `Spec.Capabilities` folds that expansion into the
   enforced policy via `EffectiveHosts`/`EffectiveSecretNames`, and rides the
   approval summary + digest like any grant (a capability makes a spec
   non-zero-grant). Surfaced on the CLI (`--capability`) and MCP
   (`capabilities`). The bring-your-own-agent shape is an operator's own
   agent running inside the box, confined to the capability's hosts — e.g.
   Gmail + Anthropic for a drafting agent. RunAnywhere stays
   keyless/LLM-free — the box is scoped here; the agent reasons inside it.
   Remaining foundations (scope enforcement, a control-plane surface) are
   planned, not built; persistence + re-attach landed as step 6.
5. ✅ Real egress scoping — `--registries` no longer means all egress
   (2026-07-27): `internal/egress` is the policy language (canonical
   hostname parsing, exact + single-label-wildcard patterns, `Policy` with
   `Allow`/`Hosts`/`Merge`), and `internal/egress/registry` is the host
   table behind the registry grant (pip → pypi.org + files.pythonhosted.org,
   npm, gem) plus the toolchain's own provisioning hosts. `sandbox.Command`
   swapped `AllowRegistries` for a `Phase` (`PhaseProvision`/`PhaseRun`),
   and `NetworkPolicy.EgressFor(phase)` is the single place the
   phase→allowlist mapping lives, so a backend cannot disagree with the
   approval screen. The vz lockdown now keys on `PhaseRun` rather than the
   registry flag, which is what makes it fire in **every** session —
   previously a registries-approved session ran with no firewall at all.
   `Spec.Validate` canonicalises the allowlist (and, since the review pass,
   capability names via `capability.Canonical`) in place so re-spelling a
   grant is not a policy change; wildcards parse but are refused by both
   `Validate` and the vz renderer, because a resolve-and-pin firewall
   cannot enforce one and an unenforced line on the approval screen is
   worse than a failed start. `selftest` gained a second VM proving a
   registries session reaches pypi.org and is blocked from google.com.
   `docs/egress.md` documents both new packages.
6. ✅ Persistence & long-lived environments
   (2026-07-28): `--persist` / MCP `persist` makes a session a durable
   environment whose guest disk survives a stop, so an agent can live in a
   box for weeks instead of rebuilding it per task. Persistence is a grant
   (summary, digest, non-zero-grant — so `execute_code` can never acquire
   one), and **the disk is bound to the digest that created it**:
   `session.claim` refuses a start whose policy digests differently rather
   than re-attaching, which is what stops state written under a wide grant
   reaching a session approved under a narrow one. The seam gained
   `Spec.StateDir` (persistence as a caller-owned *location*, never a
   policy: set → `Create` re-attaches, `Close` keeps) plus
   `Instance.Pause`/`Resume`. Lifecycle: stop parks (`StatusStopped`, disk
   kept), `Resume` unpauses or re-boots with the recorded spec (no new
   approval — nothing can widen), `Destroy` is the only delete, and
   `State.Provisioned` lets a resume skip runtime setup and boot installs.
   In the vz backend a persistent instance keeps its cloud-init identity,
   its MAC (which must persist *with* the hostname — see the docs) and its
   SSH key beside the disk. `selftest` gained a third VM proving guest-disk
   state survives a stop and re-attach, and that pause/resume leaves the box
   usable. Not built: VM-state snapshots — but the probe now in `selftest`
   reports Apple *does* support save/restore for our config on macOS 15.6 /
   arm64, so that is an opportunity, not a blocked path.
7. ✅ Long-running processes get a home in the session model
   (2026-07-29) — the last thing standing between an agent and "start the
   dev server, then curl it".
   Three fixes with one root cause (the surface assumed every command
   terminates): (a) `runGuest` in the vz backend drives an exec's result
   from the remote **exit status** instead of `ssh.Session.Wait`, whose
   channel-EOF dependency let any process that inherited the SSH pipes
   decide when a command "finished" — a detached `uv run` server wedged the
   session's whole exec queue, silently and unrecoverably over MCP;
   (b) **managed processes** (`internal/session/process.go` + four daemon
   ops, on both surfaces): named, supervised, launched under `setsid` with
   a per-process log on the guest disk, liveness probed from the guest
   (pid in `/dev/shm`, so a tmpfs makes it boot-scoped by construction — the
   same reasoning as the daemon's flock), state in `state.json`, and
   opt-in replay on resume; (c) idle now means "no client contact **and**
   nothing running", and every stop records its reason
   (`State.StopReason`) so `sandbox list` can answer "why is my thing off?".
   Plus: a contended exec queue tells the caller what holds it instead of
   hanging, and each exec runs in its own session so a cancelled one no
   longer leaves an orphaned `bash → uv → server` tree behind (which
   accumulated in a `--persist` box). `selftest` gained the exec half on a
   real VM; the process half is covered against the fake backend.
8. ✅ A pause stops being able to destroy the box (2026-07-29) — the same
   class of bug as step 7, one layer down: that surface assumed every
   command terminates, this one assumed the guest connection outlives
   everything on it. An instance holds exactly one SSH connection and
   every exec, liveness probe and forwarded port rides it. A **forwarded
   port stays reachable from the host for the whole pause**, so a
   connection arriving then was tunnelled into a guest with stopped
   vCPUs; nothing acknowledged it, the host TCP stack gave up after ~2
   minutes, and the connection everything else depended on was gone for
   good — `dialGuest` ran once at boot and nothing ever re-dialled. The
   listener stayed open throughout, so the box came back reporting
   `ready` and answering every connection with an instant reset: it read
   as a broken server, not a broken tunnel, and one browser tab left open
   on `localhost:8080` was enough to cause it. Two halves, both needed:
   `Pause` closes a forwarding gate *before* the vCPUs stop (a forwarder
   now asks for the connection per accepted connection instead of
   capturing one, so a paused box refuses fast and keeps its host
   address), and `Resume` probes the old connection and re-dials when it
   did not survive — re-creating nothing inside the guest, which never
   rebooted. `sandbox.Instance` states both as backend obligations.
   Covered three ways: real in-process SSH server tests for the forwarder
   (`forward_test.go`, no VM needed, and they fail against the old
   behaviour), a `sandboxtest` fake that can model a dead transport
   (`BreakTransport`) for the seam contract, and `selftest`'s persistence
   case, which now pauses with a live forward and connects through it.
9. ✅ The Linux backend (2026-07-30) — `internal/sandbox/linuxns`,
   `linux-rootless`: a rootless container of kernel namespaces (user,
   mount, pid, net, ipc, uts) with a **single** uid/gid mapping, so the
   host user is uid 0 inside and no setuid helper (`newuidmap`) is needed —
   installing one would break the constraint the project exists for. Root
   is an overlay of a shared Ubuntu 24.04 base tree (downloaded once,
   checksum-verified, then *prepared inside a sandbox of this backend*:
   python3, pip, curl, ca-certificates, procps) plus a per-instance upper
   layer, the repo bound at `/app`, a private /proc, /dev, /tmp, /run, then
   `pivot_root` with the old root detached. RunAnywhere re-execs itself as
   the sandbox's init (`linuxns.InitArg`, dispatched in `main.go` before
   anything else — a program that fails to route it gets a child running
   *itself* inside the namespaces); one socketpair carries exec, dial-in,
   dial-out, freeze/thaw, with descriptors passed alongside the frames.

   The egress story is the interesting half and is **stricter than vz's**.
   The sandbox's netns is empty — no interface, no route, no resolver — so
   deny-by-default is the kernel's rather than a firewall's, and the single
   way out is an HTTP+SOCKS5 proxy init serves on loopback whose every
   connection becomes a "dial this host for me" request the *host* answers
   only if the approved policy allows that name. Three consequences: the
   check is per-connection **by name** (so wildcards are enforceable here,
   and DNS rotation is a non-issue); the **provision phase is policed too**,
   closing the gap vz still has; and resolution happens host-side, so
   loopback and link-local are refused however an approved name resolves —
   an allowlist entry can never become a route to the host's own services
   or a cloud metadata endpoint. The cost, stated plainly: only
   proxy-aware clients get out (everything `internal/toolchain` drives is;
   a raw TCP client fails closed).

   Verified end to end on a real Linux kernel as a non-root user: all
   seven runtimes provision, `pip install` works under a registries-only
   policy, exec/cancellation/detached processes, port forwarding,
   pause/resume through a live forward, and persistence via the overlay
   upper layer. `runanywhere selftest` passes on both backends.

   **Not done, deliberately:** the Linux secret store. `internal/secrets`
   still falls back to `nullStore` + environment resolution off Linux's
   keychain. A Secret Service (D-Bus) implementation needs a desktop
   session to mean anything, and the primary Linux user — an agent in CI or
   on a headless box — has no keyring for it to talk to and supplies
   secrets by environment already, which works today. Untested credential
   code was the worse trade.
10. ✅ Editing a box that already exists (2026-08-05) — the missing verb:
    everything before this could create a box and destroy one, so an
    environment that turned out to need one more host was a rebuild, and a
    persistent one was a rebuild the human had to be talked into.
    `sandbox update <name>` (MCP `preflight_update` / `sandbox_update`)
    re-approves a policy and restarts the box under it.
    The shape follows from two facts already in the code. First, **a policy
    can only take effect on a fresh instance**: both backends latch the
    run-phase allowlist on the first run-phase command and never lift it,
    and secrets and the mount are fixed at `Create`. So an update stops the
    box and boots it again — there is deliberately no "apply what we can,
    live" path, because a policy half in force is a policy nobody approved.
    Second, **a persistent disk is bound to the digest that created it**
    (`claim` refuses anything else), so an update is precisely the act of
    re-binding it, and is built as the one caller allowed to: it carries the
    box's durable bookkeeping over (`Created`, `Workspace`, `Provisioned`,
    `Processes`) and writes the new policy's digest, but only after a human
    approved that specific move. Hence `Spec.UpdateDigest(prev)` — a digest
    of the **transition** (session name + from-digest + to-digest), so an
    approval cannot be replayed against another box or against one that has
    since moved — and `Spec.RenderUpdate`, which leads with the diff
    (`DiffSpecs`/`Widens`, since nobody spots one new host in a list of nine)
    and then states what a human cannot see at all: the disk carries old
    state into the new policy, a dropped package stays installed on an
    existing disk, and autostarted processes run under the new policy on the
    restart the update performs. Approval is never waived here — not for a
    narrowing update, not for a zero-grant session — and dropping `--persist`
    is refused outright rather than becoming a second way to delete a disk.
    Only the fields passed change, on both surfaces, for the same reason
    `Autostart` is a `*bool`: on the CLI via `flag.Visit`
    (`specFlagSet.apply`), over MCP by reading key presence off the raw JSON
    (`plannedUpdate`), because an absent field and a zero value are otherwise
    the same thing and an omission is the one change an approval screen
    cannot show. An ephemeral session survives its own update — the stop half
    (`stopKeeping`, the `keep` flag on the stop op) leaves the session dir
    behind so the `/app` workspace and the process records are still there for
    the boot that follows, where an ordinary stop would have deleted them.
    Alongside it, the same edit-then-apply split for the work inside the box:
    `process edit` changes a process's command / ready port / autostart
    without touching what is running (and is the only way to change one that
    is currently up, since `start` refuses that), and `process restart` is the
    apply step — one op rather than stop+start, so a restarted process is
    *running* rather than stopped-then-started and an autostart replay still
    brings it back. It is also the answer to the failure agents hit
    constantly: a file written to `/app` or a package just installed is
    invisible to a server that started before it. Arming autostart on a
    persistent environment now needs `--confirm-autostart` /
    `confirm_autostart`, checked in the daemon rather than in each surface.
    Covered against the fake backend: the re-bind (and that the policy the
    box was updated *away from* can no longer re-attach), provisioning and
    processes surviving, an ephemeral workspace surviving, the refusal to drop
    persistence, the diff's widen/narrow classification, and — in
    `cmd/runanywhere` — an update-command round trip in the shape of
    `TestStartCommandRoundTrip`, which for a delta has one more thing to
    catch: a field the printed command forgets does not vanish, it silently
    keeps its old value.
    Two bugs from this step are worth remembering, because neither was
    visible by reading. (a) `specFlags` was refactored into a struct holding
    `*stringList`/`*intList`, initialised as `&stringList{}` — an EMPTY slice,
    not a nil one. The digest is JSON, so every package-less spec started
    digesting `[]` instead of `null`, and the printed `start` command refused
    its own `--approved` value; `TestStartCommandRoundTrip` caught it
    immediately. Use `new(stringList)`. (b) `CheckUpdatable` was only called
    at apply time, so `update --persist=false --dry-run` rendered a full
    approval screen — including the "disk is KEPT" line that dropping
    `--persist` is precisely the falsification of — spent the human's yes, and
    only then failed. Both surfaces now call it before rendering anything, and
    `Update` still calls it too.
11. ✅ The desktop UI and the approval queue (2026-08-09) — the human's
    window, built to `docs/desktop-ui-plan.md` (now folded into
    `docs/uiserver.md` + `docs/approval.md`). `runanywhere ui` serves a
    loopback-only HTTP server with an embedded hand-written frontend
    (`internal/uiserver`, `go:embed`, no JS toolchain): every sandbox
    listed with liveness derived from the daemon's flock (`session.InfoFor`
    — zero daemon contact, so the UI is invisible to idle timers,
    `TestDiskRoutesNeverDial`), each box's policy shown as `Spec.Render()`
    verbatim beside a structured breakdown, lifecycle verbs as server-side
    jobs (202 + job id, one per session, a blocked pause publishes a
    clock), destroy behind a server-side typed-name + digest gate, and
    policy editing through `session.Update` with the diff and
    `RenderUpdate` shown before a server-side recomputed `UpdateDigest`
    applies it. Security: bearer token (0600 file under the session root,
    header-only, constant-time), single-use expiring bootstrap URL, strict
    Host allowlist (the DNS-rebinding defence), full CSRF gate on every
    POST, uniform empty-404 rejection with token-before-existence, CSP
    with no unsafe-inline, no cookies ever, loopback-only enforced at New.
    Prerequisites landed with it: `session.ValidateName` (the name
    alphabet as an exported filesystem guard), the preflight pair hoisted
    to `internal/approval` (round-trip tests unchanged), and the daemon's
    idle-timer classification as data (`opTable` — ping/list_processes/
    process_logs/pause no longer reset idle; the file ops do).
    The M5 half: `internal/approval/queue` — durable approval records
    under `os.UserConfigDir()/runanywhere/approvals` (never the
    agent-settable session root), pending→approved/denied/expired/canceled,
    a 5-minute single-use yes consumed (digest AND byte-equal summary)
    inside `session.Start` before the daemon spawns; `sandbox approval
    request|status|cancel` and MCP `request_approval`/`approval_status`
    (non-blocking by design); opt-in `approval.require_gui` in config.json
    (a file, never env); preflight now reports
    `approval_required`/`approval_mode` so agents learn the flow instead
    of guessing. The digest gate that lived in the CLI and MCP separately
    moved into `Start` — one gate, one place, `ZeroGrant()` still the
    exemption that keeps `execute_code` a single call. And the
    approval-screen forgery hole is closed at the source: `Spec.Validate`
    now refuses unrenderable secret names, `SetEnv`, and `RepoDir`
    (control/invisible characters, bidi overrides, non-clean paths).
12. ⬜ Windows backend; then prebuilt per-stack base images, memory/disk
    caps, save/restore, real signing/notarization, Wasm tier exploration.

**Removed (2026-07-23): the `runanywhere.md` manifest and the
manifest-driven `run` flow.** `internal/manifest`, `internal/genmanifest`,
`internal/plan`, `internal/preflight`, `internal/orchestrator` and the
`run`/`plan`/`validate`/`generate` commands are gone. RunAnywhere no longer
looks for a manifest inside a repo; sessions are the only execution
surface, and the agent driving RunAnywhere decides build/serve commands
itself (via exec) instead of a manifest declaring them. The session spec
absorbed the manifest's approval-relevant facts (network, secrets, ports,
packages); the approval contract (digest, no-skip) carried over unchanged.
Build-failure recovery likewise lives with the external assistant debugging
through sessions — there is no LLM call anywhere in RunAnywhere.

Known gaps within the done steps:

- **The provision phase is not firewalled at all — on the vz backend.**
  (The linuxns backend closes this: its enforcement point is a host-side
  proxy that exists before the sandbox does, so both phases are policed
  from boot. What follows is about vz only, and is now the clearest case
  of the two backends disagreeing about how much of the approval screen is
  real.) `EgressFor(PhaseProvision)`
  and `NetworkPolicy.ProvisionHosts` compute the right scoped allowlist, but
  nothing applies it: the vz backend only applies a ruleset when it sees the
  first `PhaseRun` command (`vz_darwin.go`'s `Exec`), so toolchain setup and
  boot-time package installs run with unrestricted egress. A spec declaring
  only `{runtime: python3, packages: [requests]}` renders "Network none — all
  egress denied" while `pip install requests` executes that package's
  arbitrary setup code with the whole internet reachable. `selftest` no longer
  asserts this — it now grants the provision-phase host explicitly, so the
  check reads on both backends — but nothing asserts the opposite either,
  because on vz it would fail. This is the last place the approval screen
  promises containment a backend does not enforce, which is exactly the bar
  the security-posture section sets. The fix
  is to apply `EgressFor(PhaseProvision)` up front and re-apply the run policy
  at the transition — `nft -f` already replaces the ruleset atomically and
  `applyFirewall` is idempotent by design, and `registry.Provision()` already
  carries the apt mirrors the nftables bootstrap needs. Persistent
  environments raised the stakes: nftables rules live in guest memory, so a
  resume re-enters this window on *every* boot rather than once per
  environment (it does skip the installs themselves when
  `State.Provisioned` matches, which narrows but does not close it).
- Firewall IPs are pinned at apply time (CDN rotation mid-run gets blocked),
  IPv4-only, and DNS to the gateway stays open as a covert channel — all vz
  only, all consequences of enforcing inside the guest. Pinning hurts most in
  a durable box, which is exactly the thing that stays up long enough for an
  address to rotate out from under it.
- Wildcard patterns parse in `internal/egress` but are refused by
  `Spec.Validate` and by the vz renderer, because a resolve-and-pin firewall
  cannot enforce one. **The linuxns backend can** — that is what the
  name-aware guard this gap anticipated turned out to be — so the remaining
  blocker is a session-level policy question rather than a missing mechanism:
  `Validate` is shared, and a spec whose grants only some backends can honour
  is a worse failure than one that is refused everywhere. Lifting it means
  deciding what a wildcard means on a host running vz.
- The linuxns backend's own limits, in the same spirit: only proxy-aware
  clients reach an approved host (a raw TCP client fails closed); the kernel
  is shared with the host, which is a weaker wall than a VM; unprivileged
  user namespaces and overlayfs (Linux 5.11+) are required, and Ubuntu
  24.04+ blocks the former by default (`Available` names the sysctl); and a
  single mapped uid means an apt package whose maintainer script chowns to
  another account cannot configure, which is why the base image turns apt
  recommends off. See `docs/sandbox-linuxns.md`.
- One mapped uid also means there is **no boundary inside** a linuxns
  sandbox: every process there is uid 0 with full capabilities over the
  namespace, including over init, whose control descriptor is reachable via
  `/proc/1/fd`. What that buys hostile code is the ability to lie to the
  host about a command — forge an exit status, suppress output — and
  nothing more, because every request the host answers is either
  policy-checked (`dial-out`) or incapable of widening anything. Containment
  holds; result integrity does not. Worth keeping in view because agents
  act on results: "the tests passed" is, on this backend, a claim made from
  inside the sandbox. Closing it needs a second mapped uid, which needs
  `newuidmap`, which is an install.
- Managed processes have no supervision: one that crashes stays down and is
  reported `exited` (autostart is boot-level, not crash-level). Restart
  policies with backoff are the obvious next step, left out until something
  asks for them. Restarting one by hand is `process start <session> <name>`
  with no command, which restores everything recorded about it.
- A process's liveness is checked for one second after launch, so one that
  dies after two is reported as started and shows up as `exited` on the next
  list. `--ready-port` covers the case that matters — a server that has not
  finished binding when the agent's first `curl` arrives — by waiting up to
  30s for the port; a readiness *command* would cover the rest and is not
  implemented. Process logs are never rotated (they append across boots on
  the guest disk), are unreachable while the box is stopped, and a paused box
  reports its processes as `unknown` — suspended is neither running nor gone.
- The exec queue's wait is unbounded on purpose: a queued command is told
  immediately what it is waiting for and then waits, because any hard cap
  either breaks a legitimate long build or is too long to mean anything, and
  both surfaces cancel on their own timeouts. If agents turn out to want a
  failure instead, that is a one-line change in `execQueue.acquire`.

See `docs/sandbox-vz.md` for debugging notes on the vz backend, and
`docs/sandbox-linuxns.md` for the Linux one.

### Positioning risks to keep in view

Not blockers, but they should inform what gets built next. Revisit when a
step completes.

- **Windows carries the whole thesis, and it is next.** "Installs nothing"
  is the claim nothing else can match, and Windows is where much of the
  agent-operator population is — yet Hyper-V is absent on Home edition and
  WSL2 costs a reboot. If the constraint cannot be honoured there, the
  pitch narrows to developers on Unix. Spike it before committing to a
  design: both shipped backends found their real constraints (Apple's
  save/restore refusal, unprivileged-userns policy on Ubuntu 24.04) only
  once something was actually running.
- **"Installs nothing" has a second edge on Linux: it can also mean
  "refuses to start".** The macOS backend needs an entitlement we control.
  The Linux one needs kernel policy we do not — unprivileged user
  namespaces are off by default on Ubuntu 24.04+, and the fix is a sysctl
  an administrator runs. That is honest and legible (`Available` says
  exactly what to run) but it is still a door that can be shut on the
  platform serving the primary user. Worth watching whether distributions
  tighten further.
- **The long tail of builds is what kills tools in this genre.** Vagrant
  did exactly "clone a repo, run one command, get the app running," was
  everywhere for four years, and died to the maintenance cost of arbitrary
  environments. RunAnywhere deliberately does not own builds: the
  assistant driving it does, through sessions. That keeps us keyless and
  out of the environment-maintenance business, but it means the long-tail
  story is only as good as the session tooling the assistant gets
  (runtimes, package installs, logs, file transfer) — judge new session
  features by whether they help an agent debug repo #500.
- **The isolation primitive is commoditising underneath us.** Apple's
  `container` reached 1.0 in June 2026 doing VM-per-workload on
  Virtualization.framework, and microsandbox does local microVMs via
  libkrun. Neither is a competitor (both want OCI images and target
  developers), but `internal/sandbox/vz` should stay behind the
  `sandbox.Backend` seam precisely so it can be swapped if maintaining our
  own boot path stops paying for itself.

## Codebase guide

### The flow of a session

`cmd/runanywhere/main.go` dispatches; `sandboxcmd.go` holds the session
CLI; `mcpcmd.go` serves the same surface over MCP; `secretcmd.go` is the
`secret set` command that seeds the keychain.

1. `internal/fetch` — only when the target is a github.com URL: resolves
   it to a local cache dir via tarball download + extraction (deliberately
   no git dependency); local dirs are used in place. `fetch.Download`
   wipes the destination on re-fetch, so nothing durable belongs in a
   fetched checkout.
2. `internal/session` — `Spec` (the policy), `Spec.Render()` (approval
   screen), `Spec.Digest()` (what `--approved` checks), `Start` (spawns
   the detached daemon), `RunDaemon` (boots the VM, provisions the
   runtime via `internal/toolchain`, installs approved packages, forwards
   ports, then serves the socket protocol: exec / install / file ops /
   stop).
3. `internal/toolchain` — runtime requests → deterministic setup commands
   + env, and package lists → validated package-manager install commands.
   `internal/capability` — named capabilities (`email-gmail`) → the scoped
   egress hosts + secret names they grant; the Spec folds the expansion into
   `EffectiveHosts`/`EffectiveSecretNames`, which is what actually reaches the
   firewall and secret injection. `internal/egress` — the policy language
   (hostname canonicalisation, pattern matching, `Policy.Merge`), with no I/O
   and no notion of where enforcement happens, so the allowlist a human
   approved, the digest that pins it, and the per-connection check can never
   disagree; `internal/egress/registry` — the host tables behind the registry
   grant and behind toolchain provisioning.
4. `internal/secrets` — per-app keychain storage; sessions resolve values
   via `session.ResolveSecrets` (keychain, then environment — never a
   prompt) and hand them to the daemon through its process environment.
5. `internal/sandbox` — `ForHost()` (select.go) returns the backend
   registered for this GOOS; `main.go`'s `init` registers `vz.New` for
   darwin and `linuxns.New` for linux. The seam is
   `Backend`/`Instance`/`Spec`/`Command` in sandbox.go — the session layer
   never touches a hypervisor directly, and the two shipped backends share
   no primitive, which is the seam's real test. `main.go` also dispatches
   `linuxns.InitArg` ahead of every other argument: that is the Linux
   backend re-execing this binary as a sandbox's init, not a subcommand.
6. `internal/mcpserver` — the session surface as MCP tools over stdio
   (`preflight`, `sandbox_start/exec/…`, `install_packages`,
   `execute_code`), digest enforced server-side, request/tool-call
   logging to stderr or `--log-file`.

### The macOS backend (`internal/sandbox/vz`)

Boot sequence is documented in vz.go's package comment: Ubuntu cloud image
downloaded once and converted qcow2→raw in pure Go (image.go), per-instance
APFS copy-on-write clones (clonefile_darwin.go), cloud-init NoCloud seed ISO
for user + virtio-fs mounts (cloudinit.go), guest IP discovered from the
macOS DHCP lease table by MAC (leases.go), exec and port forwarding over SSH
(sshutil.go). firewall.go generates the deny-by-default nftables script the
backend applies inside the guest on the first `PhaseRun` command, from
`NetworkPolicy.EgressFor(PhaseRun)`; it refuses wildcard patterns rather than
silently dropping them, since it pins resolved addresses. Files are split with
`//go:build darwin` plus stubs (vz_stub.go,
clonefile_other.go) so the package compiles on every platform.

### The Linux backend (`internal/sandbox/linuxns`)

Full walkthrough in linuxns.go's package comment and `docs/sandbox-linuxns.md`.
The shape: `rootfs.go` + `rootfs_linux.go` fetch, verify and prepare the
shared Ubuntu base tree (the preparation runs *inside a sandbox of this
backend*, which is also the first thing a fresh machine exercises);
`backend_linux.go` forks the init into new namespaces and owns the host side
— the phase latch, the egress decision (`dialOut`, `guardEgressAddress`), the
lifecycle; `init_linux.go` is what runs as pid 1 inside; `mount_linux.go`
builds the root and pivots into it; `proto.go` + `conn_unix.go` are the
control protocol and its descriptor passing; `proxy.go` is the in-sandbox
HTTP/SOCKS5 listener; `script.go` and `forward.go` are shared plumbing.

Everything except the four `_linux.go` files is portable and unit-tested on
any platform (`stub_other.go` keeps the package compiling elsewhere), which
is deliberate: the proxy protocol parsing, the descriptor-passing protocol
and the tarball extraction are where the interesting bugs live, and none of
them need a Linux kernel to be wrong.

### Invariants to preserve when changing things

- `sandbox.Spec` is derived entirely from the human-approved session spec;
  backends must never widen it. `Spec.StateDir` is the one field that is a
  *location* rather than a policy — it says where a persistent instance
  lives, never what it may touch, and a backend must read no grant out of
  it.
- Session liveness is the daemon's `flock` on `daemon.lock`
  (`internal/session/liveness.go`), never the recorded pid. A pid only
  means anything inside the boot that assigned it, so after a host restart
  it can belong to an unrelated process — and an environment that wrongly
  reports itself running refuses to resume and cannot be stopped, which
  for a persistent box strands the user's data. The kernel drops the lock
  however the daemon dies and locks never survive a reboot, so pid reuse
  and restarts are both handled by construction. Keep it that way: a new
  liveness check must ask the lock, not the pid.
- A managed process's liveness follows the same rule, one level down: the
  daemon never reports a process running because it remembers a pid. It asks
  the guest, and the pid it asks about lives in `/dev/shm` — a tmpfs, so it
  cannot survive a reboot — with the probe additionally checking the pid is
  still a session leader under its own number so a recycled pid is harmless.
  A new process status must be a guest-side probe scoped to the current
  boot, never a number compared across one.
- A managed process is not a grant, and must not become one: it runs the
  commands an exec could already run under the approved policy, so nothing
  about it belongs in `ZeroGrant`, `Digest`, or `Render`'s grant lines. The
  one setting that comes close — arming autostart on a persistent
  environment — is gated in the **daemon** (`checkAutostart`), not in the CLI
  and the MCP server separately; a socket client is a socket client, and two
  copies of a check is how one of them ends up weaker. Any future
  per-process setting a human should be asked about goes there too. What
  it *did* change is what an existing approval line means — a persistent
  environment can now be given work that runs on every boot — so `Render`
  says so, and autostart stays opt-in per process. Keep both halves: the
  moment a process could reach something the session's policy does not
  already allow, it becomes a grant and needs the whole checklist below.
- Opt-in governs how autostart is switched ON, and nothing else may switch
  it off silently. A `start` on a process the session already records is a
  switch, not a description: it restores the recorded command, `ReadyPort`
  **and** `Autostart`, and only an explicit false clears it. That is why the
  argument is a `*bool` from `request.Autostart` up through
  `session.StartProcess` to the CLI's `fs.Visit` check and MCP's pointer
  field — for a bool, "not passed" and "passed as false" are one value, and
  taking the flag at face value (fixed 2026-07-29) meant an agent restarting
  a crashed server by name silently un-armed the replay a human had been
  asked about. Any future per-process setting a human is asked about
  inherits this shape.
- A paused sandbox carries no traffic, and a resumed one is usable again.
  Both are backend obligations (`sandbox.Instance`), because the thing at
  risk lives below the session layer: the daemon guards exec, install and
  every process op against a paused guest, but a **forwarded port is not
  its to guard** — it is served by the backend and is the one part of a
  paused box still reachable from outside. Whatever a backend uses to
  reach the guest, passing those bytes through writes into something that
  cannot answer, and the connection that dies is the one every exec and
  probe also rides. Equally, nothing above the seam re-creates an
  instance: for the session layer a resume *is* the whole repair, so a
  backend that returns a live VM it can no longer reach has reported
  success for a box nothing can use. Keep both halves — a gate that
  refuses without tearing the listener down (the host address must
  survive the pause), and a resume that rebuilds what the pause cost.
- An exec ends when its foreground command does. Backends must derive that
  from the guest's exit status, never from the output stream closing: a
  process the command leaves running inherits the channel's pipes, and
  letting EOF define completion hands a detached process the power to wedge
  the session's exec queue for as long as it lives — which is exactly what a
  backgrounded `uv run` server used to do. Anything long-lived belongs in a
  managed process, not in an exec that is quietly never going to return.
- A command line built from argv goes through `session.ShellCommand`
  (`internal/session/shell.go`), never `strings.Join(words, " ")`. The
  protocol carries one string because that is what the guest shell runs, and
  MCP's `command` argument is already one — but a CLI is handed a real argv,
  and flattening it does not refuse the command, it silently runs a
  *different* one: `bash -c 'echo one; echo two'` becomes the line `bash -c
  echo one; echo two`, which the shell reads as `bash -c echo` with
  `$0="one"`. Both CLI call sites did this until 2026-07-29, which is also
  why the README's own `python3 -c 'print(40+2)'` example was a guest syntax
  error. Quoting is implemented exactly once (`shQuote`, shared with the
  process scripts): a second copy is how one caller ends up weaker than
  another. Words after `--` are argv; shell syntax means `sh -c '…'`.
- Durable guest state is bound to the digest that created it. A persistent
  environment records its approved digest in `state.json`, and `claim`
  (launch.go) refuses any start whose spec digests differently — the whole
  point being that state written under one approved policy must never be
  handed to a session approved under another. `Persist` is therefore in the
  digest payload too, so dropping it is a mismatch rather than a silent
  delete: a durable environment is only ever removed by `sandbox destroy`.
- **`session.Update` is the only thing that may re-bind that disk, and the
  `updating` flag through `claim` is the only way it does.** Keep both halves
  of why it is safe: a human approved *this specific transition* (the digest
  covers session name + from + to, so it cannot be replayed against another
  box or a box that has since moved), and the summary they saw stated what is
  being carried across rather than only what the destination policy allows.
  An update that skipped either would be exactly the escalation `claim`
  exists to refuse, wearing a verb. Corollaries worth not re-deriving: never
  waive approval for an update (a narrowing one still carries old state into
  a new policy, and a zero-grant destination is not a zero-grant *move*);
  never let an update turn `Persist` off (`checkUpdatable`), or `update`
  becomes a second `destroy` that deletes a disk without saying so; and write
  the new digest to `state.json` before booting, so every later boot is
  checked against what was actually approved.
- A refusal belongs before the approval screen, not only before the apply.
  `session.CheckUpdatable` is exported for exactly that: every surface calls
  it as soon as it knows the target and the new policy, because a summary
  shown for a change that cannot happen has already spent the human's
  attention — and in the one case there is, it spends it on a screen that
  says the opposite of what the edit would do. `Update` re-checks, because the
  guarantee belongs to the operation rather than to whoever asked for it.
- An edit changes only what the caller mentioned. Both surfaces have to
  distinguish "not passed" from "passed as the zero value" — `flag.Visit` on
  the CLI (`specFlagSet.apply`), key presence in the raw JSON over MCP
  (`plannedUpdate`) — for the same reason `Autostart` is a `*bool`: an edit
  that reset unmentioned fields would revoke grants by omission, and an
  omission is the one change an approval screen cannot show. A repeatable
  flag that empties a list has to be emitted in its clearing form (`--pkg=`),
  and a cleared list must be nil rather than an empty slice, because the
  digest is JSON and `null` is not `[]`.
- `Command.Phase` — not a per-command grant — selects which of the approved
  `NetworkPolicy`'s host sets a command runs under. The session daemon sets
  `PhaseProvision` on toolchain and boot-install steps and `PhaseRun` on
  everything an agent asks for (including mid-session installs, which need no
  extra reach: a registries-approved session already has the registry hosts in
  its run-phase allowlist). Backends must derive rules from
  `NetworkPolicy.EgressFor(phase)` rather than reading the fields directly —
  that is the single place the phase→hosts mapping lives, and what keeps
  "backends never widen the spec" mechanically true. The vz lockdown is
  one-way: once `PhaseRun` has latched it, nothing lifts it for the life of
  the instance.
- Packages are a grant: agent-proposed package lists must stay in the
  approval summary and the digest, and the only agent input that reaches
  an install command line is a package name that passed
  `toolchain.ValidatePackages`. When packages are declared the digest also
  folds in the runtime's package manager (pip/npm/gem), so an approved
  `pip install requests` cannot be started as `npm install requests` (a
  different package) under the same digest — the runtime is otherwise
  excluded from the digest.
- Capabilities are a grant: a named capability (`internal/capability`)
  expands into egress hosts + secret names, and that expansion is the ONLY
  path it reaches enforcement — via `Spec.EffectiveHosts` /
  `EffectiveSecretNames`, never a capability-specific backend hole. It must
  stay in `ZeroGrant` (so `execute_code` can never acquire one), in the
  approval summary, and in the digest (by name AND by expansion, so editing
  what a capability grants forces re-approval). Adding a grant type means
  touching all of Spec/Validate/ZeroGrant/Digest/Render + both input
  surfaces (CLI `specFlags`, MCP `specArgs`) in lockstep — plus the two
  places that *describe* the grant set in prose and drift silently because
  no test reads them: `sandboxUsage` in `cmd/runanywhere/sandboxcmd.go`
  (its zero-grant sentence and policy-flag list) and the
  `use-runanywhere` skill. A grant type now also has to survive being
  *edited*: `specFlagSet.apply` (CLI) and `plannedUpdate` (MCP) each need a
  line for it, or `sandbox update` will silently drop it from any spec it
  touches, and `DiffSpecs` needs one too or the change will not appear on the
  screen that approves it. `TestUpdateCommandRoundTrip` is the guard, and new
  fields belong in its table. Capabilities shipped without either, so the
  skill told agents a `--capability` session was zero-grant and needed no
  approval; the usage text still described the pre-scoping `--registries`.
  A grant an agent never learns about is a grant it will not put in front
  of a human. `Persist` followed the same checklist, and added one more
  place to check: a grant that changes what an *existing* line on the
  approval screen means (persistence falsifies "removed with the session"
  and "stops by itself") has to edit those lines too, not just append
  its own. And one more place, which is code rather than prose:
  `makeSessionPreflight` rebuilds the `sandbox start` command a human is
  handed, so a field missing there prints a command that boots a *different*
  session than the one just approved.
- The printed start command must boot the session the summary described.
  `makeSessionPreflight` is not a convenience — it is the approval screen's
  other half, and it must carry every flag that can change what `Render()`
  says or what `Digest()` covers, not merely the grants. Both halves have
  broken (fixed 2026-07-29): dropping `--idle` printed a command that stops
  itself after 30m under a summary reading "no timeout", and dropping
  `--setenv` — not a grant, absent from `ZeroGrant`, but *in* the digest —
  printed a command carrying an `--approved` value its own flags could not
  produce, so `start` refused it outright. It is built as an argv and
  rendered through `session.ShellCommand`, because a repo dir or a
  `--setenv` value may contain spaces and an un-copy-pasteable command is
  the same defect in a different costume. `TestStartCommandRoundTrip`
  (`cmd/runanywhere/sandboxcmd_test.go`) parses the printed command back
  through the real flag parsing and asserts the resulting spec's `Render()`
  and `Digest()` match what was approved; keep new spec fields in that
  table. MCP needs none of this — its `preflight` returns `Render()` plus
  the digest and the agent re-sends its own arguments, so there is no
  reconstruction to drift. `makeSessionUpdate` is the same contract for
  `sandbox update`, with one extra trap: its command is a *delta*, so a flag
  it forgets does not merely default — it leaves the box's existing value in
  place under a summary that said the value changed.
- The digest is a function of the *grants*, never of their spelling. Any
  grant expressed as a name gets canonicalised in `Validate` **in place**
  (so Render and the preflight flag list show what the digest covers) AND
  again inside `Digest` (so a spec built in code — a test, a future caller
  — cannot produce a digest that disagrees with the one a human approved):
  `egress.NewPolicy(...).Hosts()` for `AllowHosts`, `capability.Canonical`
  for `Capabilities`. Keep both halves when adding a name-shaped grant —
  case, order, and repeats must all collapse to one form, or a human gets
  asked to re-approve a session that changed in no way, which is how
  digest mismatches stop meaning anything. Canonicalisers must return nil
  for an empty input, so a spec that never used the field keeps its digest.
- Secret values exist only in memory and as sandbox env vars: never on
  disk, never in argv, never in the repo dir, never in MCP tool traffic
  (names only).
- Toolchain state (venvs, caches, npm prefixes) goes on the guest's own
  disk via runtime `Env`, not the shared /app mount — heavy small-file IO
  over Apple's virtio-fs is slow and flaky. This is also why a persistent
  environment carries its toolchain across a resume: the guest disk is
  what persists, so anything parked on the /app mount instead would be the
  only thing that didn't. Managed-process logs follow the same rule and for
  the same reasons, plus one more: a process's output belongs to the box,
  not to the user's repo.
- The workspace is always mounted at `/app` in the guest
  (`session.GuestAppDir`, mirrored by the vz backend's constant).
- Session file ops never reach outside the workspace mount
  (symlink-escape safe, 8 MB cap).
- The UI dials a session's socket only on explicit user action —
  `docs/uiserver.md`'s route table (its `source: disk|daemon` column) is the
  contract. Everything the list and detail views poll is answered from disk
  and the daemon's flock (`session.InfoFor`), so a UI left open is invisible
  to every idle timer; the M0c op-classification is what makes even an
  explicit probe cost nothing. A new UI route that contacts a daemon is a
  POST, goes in that table, and gets a reason it cannot be triggered by a
  prefetch.
- The loopback UI server is authenticated and origin-checked, or it is a
  remote-destroy button — and **loopback is not a permission boundary**:
  every uid on the machine can connect and TCP has no peer credential. The
  bearer token is the only boundary; it lives in a header and a 0600 file,
  never a URL, never a cookie. `New` refuses non-loopback addresses before
  a listener exists, and there is no flag to change that.
- The policy a UI shows is `Spec.Render()` verbatim, because a re-worded
  rendering is a second source of truth for the approval screen — the bug
  class the digest exists to close. Structured views may sit beside the
  verbatim bytes, never instead of them; same rule for `RenderUpdate` on
  the edit screen.
- An approval record is **evidence of human presence, never proof**: the
  agent runs as the same OS user as the queue, so any process that user
  runs can forge a record; no software-only signature fixes that. Keep the
  honest framing in every surface and doc; keep the queue out of the
  session root (agent-settable), keep enforcement a config file (never
  env, which the agent's harness controls), and keep `Consume` comparing
  the summary bytes as well as the digest — digest equality alone re-opens
  the makeSessionPreflight bug class. The digest gate itself lives in
  `session.Start` — one gate, one place; do not grow a second copy in a
  surface.
- `execute_code` only ever runs in a zero-grant session — that is what lets
  it auto-start with no approval. It must verify this on *every* path: when
  reusing an existing `exec-<runtime>` session it re-checks
  `state.Spec.ZeroGrant()` and refuses a session something else claimed with
  a grant, not just when booting a fresh one. Keeping every new grant in
  `ZeroGrant` is what makes this hold automatically — persistence included,
  so `execute_code` can never end up in a durable box.

Per-package docs live in `docs/` (one markdown file per internal
package, plus an index); keep them current when a package's surface or
invariants change.

### Building, testing, verifying

- `go test ./...` and `go vet ./...` run everywhere with no entitlement —
  unit tests use `internal/sandbox/sandboxtest` (in-memory fake backend)
  and pure-logic tests in each package. All green as of 2026-07-30.
- Anything touching the real VM path needs `./scripts/build.sh` (go build +
  codesign with `build/vz.entitlements`), then `./runanywhere selftest` —
  the backend's e2e acceptance test: boot, exec, repo mount, and all three
  egress-policy cases. First run downloads a ~600 MB base image (cached).
- `selftest` is backend-agnostic and is the acceptance test for the Linux
  backend too — no entitlement, no signing, just `go build` and run it on a
  Linux host (first run downloads and prepares a ~30 MB base rootfs). Both
  backends pass it as of 2026-07-30. Note what it asserts about phases: the
  spec grants a provision-only host so the provision-phase check means the
  same thing on a backend that firewalls provisioning and one that does not,
  and the persistence check asks the state dir to be non-empty rather than
  naming an artifact, because durable state is a disk image on one backend
  and a directory layer on the other.
- Cross-checking the Linux backend from a Mac: `GOOS=linux GOARCH=… go
  build` and run it in any Linux VM you already have (a `podman machine` is
  enough — it is a real kernel, and `su - core` gets you the unprivileged
  path rather than root's). Watch for hosts your network blocks: `selftest`
  hard-codes `example.com` as its allowlisted host, and a network that
  resets it will fail the run for reasons that have nothing to do with the
  sandbox — check the host can reach it before believing the failure.
- `./scripts/install.sh` puts the repo's binary on the PATH
  (`/usr/local/bin/runanywhere`, or `--prefix DIR`): it rebuilds via
  `build.sh` first (`--no-build` to skip), swaps atomically through a
  temp name so a running process is never rewritten under itself, and
  verifies the *installed* file still carries the virtualization
  entitlement — an unsigned or stale binary in place of a signed one is a
  vz backend that dies at boot, so the check belongs after the copy rather
  than before it. It also warns when sessions are running (their daemons
  keep the old binary until restarted) and when any *other* `runanywhere`
  sits on PATH — every one of them, not just the first hit, because PATH
  order is not a property of the machine but of the shell: a `~/.zshrc`
  that prepends `~/.local/bin` (uv's `env` script does) puts it ahead of
  `/usr/local/bin` in a fresh login shell while leaving it behind in the
  shell running the installer, so `command -v` alone reports the winner
  *here* and stays silent about the copy that wins *there* (fixed
  2026-07-30, after a stale install shadowed a fresh one for two days).
  It also says so when the install prefix is not on PATH at all.
- Debugging the VM: `RUNANYWHERE_DEBUG_KEEP=1` keeps instance state dirs;
  hidden `runanywhere debugvm <dir>` gives an interactive exec loop
  (details in `docs/sandbox-vz.md`'s Debugging section).
- Releases: pushing a `v*` tag runs `.github/workflows/release.yml` —
  vet/test, then prebuilt binaries for darwin arm64/amd64 (cgo, codesigned
  with the vz entitlement on a macOS runner) and static linux amd64/arm64,
  tarballs + SHA256SUMS published as a GitHub release. `main.version` is a
  `var` stamped via `-ldflags`. macOS signing is ad-hoc until the Developer
  ID / notarization repo secrets documented in the workflow header are set;
  until then browser-downloaded binaries hit Gatekeeper quarantine (curl
  installs are unaffected — the README Install section covers this).

## Working conventions

- Never introduce a runtime dependency (Python, Node, etc.) in RunAnywhere itself — single static Go binary, always. Runtimes exist only inside the guest, provisioned by `internal/toolchain`.
- The UI frontend is hand-written vanilla files under `internal/uiserver/assets`, shipped via `go:embed` — no JS toolchain, no bundler, no `node_modules`, ever. The binary is the trust artifact and the JS that ships is the JS a reviewer reads; it is also what makes the no-unsafe-inline CSP possible. `innerHTML` is banned (a test greps for it); DOM is built with `createElement`/`textContent`.
- Prefer boring, auditable dependencies; this tool asks users to trust it with code execution.
- Judge every feature against the primary user: an agent driving the CLI/MCP surface on an operator's behalf. Ergonomics belong to the agent; approval belongs to the human. A feature that serves neither is out of scope.
- Build with `scripts/build.sh`, not bare `go build` — the binary must be codesigned with the virtualization entitlement (`build/vz.entitlements`) or the vz backend won't start.
- A Stop hook (`.claude/hooks/remind-claude-md.sh`) blocks the end of a Claude session once when source files are newer than CLAUDE.md. Update the stale sections (this status list, the `docs/` package docs); if nothing is stale, `command touch CLAUDE.md` to clear the check (always use the `command` prefix: this machine's zsh profile defines a `touch` function that SSHes to a remote host).
