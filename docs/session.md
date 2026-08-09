# internal/session — persistent sandbox sessions

One VM held by a background daemon across CLI invocations, so an agent
can boot once and exec repeatedly (build, test, read the failure, retry)
instead of paying a VM boot per command. This is the engine behind
`runanywhere sandbox …` and the MCP server; both are thin clients of it.

## Model

A session is a **fixed, user-approved policy** (`Spec`) plus a daemon
process owning one `sandbox.Instance`:

- `Spec` — name, optional repo dir (mounted read-write at `/app`; when
  absent the daemon creates a private scratch **workspace** under the
  session dir and mounts that instead — it lives and dies with the
  session), optional runtime (a toolchain from `internal/toolchain`
  provisioned before any command), optional **packages** (installed by
  the runtime's package manager at boot in the provision phase — the
  way an agent proposes dependencies), egress allowlist, whether package
  registries are reachable (`AllowRegistries`, session-wide: an
  interactive session can install at any point, so registry access is a
  declared, approved property rather than something the daemon infers
  per command — `RegistryHosts()` expands it to the concrete hosts that
  ride the summary and the digest), **capabilities**
  (named bundles of scoped egress + secrets for an agent running inside the
  box — see `internal/capability`), forwarded guest ports, secret *names*,
  extra `$`-expanded env, **persistence** (`Persist`: keep the guest disk
  when the session stops, so a durable environment can be resumed instead
  of rebuilt), idle timeout, and an optional hard lifetime cap
  (`MaxAgeSeconds`). `EffectiveHosts()` / `EffectiveSecretNames()` fold each
  capability's expansion into the enforced egress allowlist and injected
  secrets, so a capability's hosts are genuinely what the firewall confines to.
  `Validate()` canonicalises `AllowHosts` and `Capabilities` **in place** (see
  [egress](egress.md)), so a re-spelling is never mistaken for a policy change;
  it also rejects wildcard hosts, which no backend can enforce yet.
- `Spec.Digest()` — sha256 over the approval-relevant fields (everything
  except name, timeouts, and runtime — those grant no capability;
  packages, capabilities AND persistence ARE covered, capabilities by name
  and by their expanded hosts/secrets so editing what a capability grants
  forces re-approval): `sandbox preflight` reports it, the human approves the
  rendered summary, `sandbox start --approved=<digest>` refuses on mismatch.
  For a persistent environment the digest does double duty — its guest disk
  is *bound* to it, so no other policy can re-attach (see Lifecycle).
- `Spec.ZeroGrant()` — true when the spec asks for nothing a human
  could meaningfully approve: no repo dir, no egress, no registries, no
  packages, no secrets, no capabilities, no forwarded ports, and nothing
  that outlives the session (`Persist`). Zero-grant sessions start
  **without the digest ceremony** (CLI and MCP alike); anything above
  zero-grant keeps it in full. This is what makes the code-interpreter
  shape (`execute_code` over MCP) a single tool call.
- `Spec.Render()` — the human approval summary; the single source of
  what a human sees before granting a session its policy. `Validate`
  guards its legibility at the source: secret names and `SetEnv` keys must
  be environment-variable names, and `SetEnv` values and `RepoDir` refuse
  control and invisible characters (Cc/Cf/Zl/Zp — newlines that forge
  rows, ANSI escapes that rewrite them, bidi overrides that reverse them),
  with `RepoDir` also `filepath.Clean`-stable and length-capped. The same
  reasoning `egress.canonName` applies to hostnames, extended to the other
  fields on the same screen — closed once, for the terminal, MCP, and GUI
  alike.
- `ValidateName` — the session-name alphabet as an exported guard. A name
  becomes a directory, a socket path, and a URL segment, so any surface
  turning caller input into a session path calls this before touching the
  filesystem. `InfoFor` is `List` for one name — liveness from the
  daemon's flock, zero daemon contact — which is what the UI's disk-only
  routes are built on.

## Anatomy

```
<root>/<name>/            root = UserCacheDir/runanywhere/sessions,
  state.json              overridable via RUNANYWHERE_SESSION_ROOT
  daemon.sock             (keep it short: unix socket paths cap ~104 bytes)
  daemon.lock             flock held by the running daemon = liveness
  session.log
  workspace/              only for repo-less sessions: the dir at /app
  vm/                     only for Persist sessions: the backend's durable
                          state (guest disk + the key that reaches it),
                          handed over as sandbox.Spec.StateDir
```

`Start` (launch.go) is also where the **approval gate** lives — once, for
every surface, in a fixed order: `Validate` → digest match
(`StartOptions.Approved` must equal the spec's digest for anything above
zero-grant; surfaces wrap `ErrNeedsApproval` with their own wording) →
opt-in GUI-record consumption (`approval.require_gui` in the user's
config.json makes Start spend a queue record whose digest AND summary
byte-match this policy — `internal/approval/queue`, `docs/approval.md`) →
`claim` → spawn. `Resumed` and `Update` are the exemptions: nothing widens
on a resume, and an update carries its own transition approval. The record
is spent before the daemon spawns, so a boot-crash loop cannot replay one
yes.

`Start` then claims the name via `claim()` (reaping a stale dir
whose pid is dead, and re-attaching rather than reaping a persistent
environment — see Lifecycle), writes `state.json`, and spawns the same
binary as a detached
process — hidden `sandbox-daemon` command — with stdout/stderr pointed
at `session.log`, then polls state + socket until ready, streaming boot
progress. `RunDaemon` (daemon.go) creates the workspace if needed,
boots the VM, provisions the spec's runtime (fixed, RunAnywhere-authored
setup commands run in `sandbox.PhaseProvision`), installs the spec's
approved packages the same way (a command built by `internal/toolchain`
from the digest-covered list — the session's own policy, including a
zero-grant deny-all, applies to everything after), forwards ports, then
serves a JSON-lines protocol on the unix socket: one request per
connection (`ping`, `exec`, `install`, `pause`, `resume`, `stop`,
`write_file`, `read_file`, `list_files`, `start_process`, `stop_process`,
`list_processes`, `process_logs`), exec output streamed back as
base64 frames ending in a `done` frame with the exit code. A resumed
environment skips provisioning entirely: `State.Provisioned` records what
its disk already carries, so the runtime setup and boot-time installs run
once rather than on every boot (which also keeps a long-lived box out of
the provision phase's wider egress). The `install` op runs the
runtime's package manager for a mid-session install and is refused
unless the session was approved with `AllowRegistries` — that grant
already covers installs; anything else would widen the policy. It runs in
`PhaseRun` like any other agent-driven command, because a
registries-approved session already has the registry hosts in its
run-phase allowlist and so needs no extra reach. Clients (client.go) are
used by both `cmd/runanywhere` and `internal/mcpserver`.

The file ops are host-side IO on the workspace mount — the same bytes
the guest sees at `/app` — capped at 8 MB per transfer and scoped
strictly to the mount: absolute paths, `..`, and symlinks whose resolved
target lies outside (guest code can plant those in `/app`) are refused
by `hostPath`/`resolveUnder`, which resolve component by component.

### Command lines and quoting (shell.go)

A command crosses the socket as **one string**, because one string is what
the guest's shell runs. That suits MCP, whose `command` argument is a shell
command line by definition and is passed through verbatim. It does not suit
a CLI, which is handed a real argv — everything after `--`.

`ShellCommand(words)` is the adapter, and the only supported way to build a
command line from argv. It quotes each word (via `shQuote`, the single
escaping primitive, shared with the RunAnywhere-authored process scripts)
so the guest shell splits the line back into exactly the words given.
Words that contain nothing a shell could read as syntax are left bare, so
transcripts and queue notices still read like the command someone typed
rather than like an escaping bug.

Joining argv with plain spaces instead — which `sandbox exec` and
`process start` both did until this was fixed — does not fail, it silently
runs a *different* command: `bash -c 'echo one; echo two'` flattens to the
line `bash -c echo one; echo two`, which the shell reads as `bash -c echo`
with `$0="one"` followed by two unrelated commands. The README's own
`python3 -c 'print(40+2)'` example was a guest syntax error for the same
reason. Anything reconstructing a command line from words belongs here;
`shell_test.go` round-trips the result through a real `/bin/sh` rather than
only asserting the string, because the property under test is what the
shell does with it.

The other caller is `makeSessionPreflight` in `cmd/runanywhere`, which
prints the `sandbox start` command a human is handed after approving a
summary. A repo dir or a `--setenv` value may contain spaces, so that
command is built as an argv and quoted the same way — an approval screen
whose command cannot be pasted is the same defect as one whose command
boots a different session.

### The exec queue

One agent command at a time (`execQueue`, daemon.go): it keeps output
coherent and the backend's provision→run firewall transition unraced.
Queueing is legitimate — a real `pytest` run makes the next command wait —
so the queue is not the fault; **being told nothing about it** was. A
contended queue now sends the waiting client a notice naming what holds it
and for how long (`another command is running in session "work" (started 4m
ago: pytest -q)`) before it waits, so an agent that gives up on its own
timeout still has something to report rather than an empty result. The wait
itself is unbounded on purpose: any hard cap either breaks a legitimate long
build or is too long to mean anything, and both surfaces already have their
own cancellation (a disconnecting client cancels the guest command).

Two things deliberately run **outside** the queue: a managed process's
liveness probe and its log tail. "Is my process running?" is asked exactly
when the queue is busy, and it must be answerable then. Both are
RunAnywhere-authored, read-only, take no agent input beyond a validated
process name, and reach no network — and the vz backend guards its firewall
latch with a mutex so concurrent `Exec` calls cannot race it.

## Managed processes (process.go)

An `exec` runs a command and waits for it to end. A dev server, a worker, a
scheduled job is the opposite — it is supposed to keep running — and hidden
inside an exec as `nohup … &` it leaves nothing behind that knows it exists.
A **managed process** is that record:

- `start_process` launches it under `setsid`, stdin from `/dev/null`,
  stdout/stderr to a log file of its own, and takes the exec queue only for
  the launch. It waits a beat and probes before reporting success, so "it
  started" and "it stayed up" are not confused; a process that exits
  immediately comes back as an error carrying its log. `ReadyPort` adds the
  third claim — "it is listening" — by waiting up to 30 s for the port, so
  the loop this exists for (start the server, *then* curl it) does not race
  the bind. A port that never opens is reported, and the process is left
  running: it is running, and killing it would throw away the log that
  explains it.
- **State lives in `state.json`** (`State.Processes`): name, command line,
  log path, whether it autostarts, and whether it was stopped on purpose. The
  record outlives the daemon, which is what lets a resumed environment bring
  its work back.
- **A restart by name restores the recorded process.** `start` with no
  command on a process the session already knows reuses its command line,
  its `ReadyPort` *and* its `Autostart` — the caller is operating a switch,
  not describing a new process. That is why the autostart argument is a
  `*bool` all the way down (CLI `fs.Visit`, MCP field, `request.Autostart`):
  a plain bool cannot separate "I said nothing" from "I said off", and until
  2026-07-29 the second reading won, so a crashed server brought back by name
  silently stopped coming back on the next boot. An explicit
  `--autostart=false` / `"autostart": false` is how you switch it off.
- **Liveness is always a probe, never a remembered pid.** The launcher writes
  the process's session id to `/dev/shm/runanywhere-processes/<name>.pid` — a
  tmpfs, so it cannot survive a reboot, the same reasoning as the daemon's
  `flock` — and the probe additionally checks the pid is still a session
  leader under its own number, which makes a recycled pid harmless. The log
  goes the other way: `$HOME/.runanywhere/processes/<name>.log`, on the
  guest's own disk (not the `/app` mount, for the same reason toolchain state
  stays off it), so it survives a stop and answers "what happened before it
  went down?" after a resume.
- **States**: `running`, `stopped` (on purpose — and it stays that way across
  a resume, which is what makes stop an off switch), `exited` (nobody stopped
  it and it is gone: it crashed or finished), `unknown` (the box is paused, so
  the probe has nothing to report).
- `stop_process` signals the whole session — `kill -TERM -<sid>` then
  `pkill -s`, escalating to KILL — so it reaches the children a server forks,
  and keeps the record so `start_process` can bring it back by name alone.
- **Autostart** replays a process on every boot (`startAutostartProcesses`,
  run before the socket serves, so a resumed box is already serving when
  `sandbox resume` returns).

**A managed process is not a grant.** It runs the commands an exec could
already run, under the same approved policy — same egress, same secrets, same
mount, same phase — so nothing about it enters `ZeroGrant`, `Digest` or the
flag lists. Autostart is the one place that needed a decision rather than a
default: it means agent-authored code, written *after* approval, runs on
every boot with no human present. It widens nothing, but it is a new fact
about the environment, so it is (a) **opt-in per process**, (b) named on the
approval screen of any persistent environment ("it can be given named
long-running processes … any marked to autostart run again every time it
boots"), and (c) logged by name on every boot that replays one. That is the
same legibility-over-convenience call `--persist` made.

## Lifecycle

- **Idle timeout** — `Idle()` (default 30 min) with **no client activity
  and no managed process running** and the daemon tears the VM down and
  removes the session dir (a persistent environment is parked instead —
  see below). The second half matters: the timer used to measure client
  contact alone, so a box quietly serving traffic on a forwarded port
  looked exactly like an abandoned one and was stopped under the process
  it existed to run. When the timer fires with work still in it, the
  daemon says so in the session log and rearms. A failed probe keeps the
  box up rather than killing a process that may well be alive — max-age
  still caps it either way. A *paused* box is running nothing, so it idles
  out as before.

  "Client activity" is classified **per op, as data**: `opTable` in
  daemon.go carries each socket op's handler and its idle classification
  side by side, so the two cannot drift. Work counts — exec, install, the
  file ops (an agent reading results out of `/app` for 40 minutes is
  working), the process verbs, resume. Observation does not: `ping`,
  `list_processes` and `process_logs` reset nothing, so a UI or an agent
  polling status cannot keep a box alive by accident — and `pause` does
  not either, because pausing and walking away *is* the walking away. An
  activity op touches the timer on the way in and the way out, so a long
  exec's whole duration is activity. `TestOpActivityClassification` pins
  the table.
- **Max age** — `MaxAge()` > 0 caps total lifetime regardless of
  activity (default: none) — the ceiling on "agents can spin up VMs
  freely". Persistence does not relax it, and neither does a running
  process: a hard cap stays hard.
- **Why it stopped** — every shutdown records `State.StopReason`
  (`requested`, `idle`, `max-age`, `terminated`), which `sandbox list`
  prints. For an environment whose job was to keep something running,
  "why is my thing off?" is the first question, and it should not need a
  log grep.
- **Clean stop** — `stop` op; daemon closes the instance and removes its
  dir entirely. Nothing survives a cleanly stopped session (sessions
  have no data mounts; the repo dir — or the scratch workspace, deleted
  with the session dir — is the only shared state).
- **Pause / resume** — `pause` suspends the guest's vCPUs (nothing runs,
  nothing is lost) and `resume` restarts it, both taken under the exec queue so
  a command in flight finishes first. An exec against a paused session
  gets an actionable error rather than blocking on stopped vCPUs, and so do
  installs, process start/stop and process logs.
  A **forwarded port** is the one part of a paused session still reachable
  from outside, and it sits below this layer in the backend, so the daemon's
  paused flag cannot guard it — the backend does (`docs/sandbox-vz.md`). It
  matters because a connection tunnelled into a frozen guest used to destroy
  the backend's connection to it, taking every exec and probe with it and
  leaving a session that reported `ready` and answered nothing. Resume is the
  session layer's only repair for that, which is why
  `sandbox.Instance.Resume` is required to hand back a usable instance
  rather than merely an unpaused one.
- **Crash** — the state dir remains; `List` reports it `dead`, `Stop`
  reaps it, and `Start` on the same name reclaims it. A persistent
  environment is never reaped this way: `Stop` marks it `stopped` and
  leaves the disk, so a crashed daemon costs a boot, not the environment.
- **Host restart** — the same path, and it has to be, because a durable
  environment is expected to outlive one. `Resume` re-attaches and the
  guest disk replays its journal (`selftest`'s persistence case plus a
  `kill -9` of the daemon is the same shape, and is how this is checked).
- **Client disconnect mid-exec** — the daemon cancels the exec (the
  guest command is killed) rather than wedging the session.

### Persistent environments (`Persist`)

A persistent session is a durable box rather than a scratch VM: its
guest disk lives in `<root>/<name>/vm` and outlives every stop.

- **Stop parks, it does not delete.** `shutdown` closes the instance,
  keeps the dir, and records `StatusStopped`. `List` reports `stopped`
  (distinct from `dead`, which really is wreckage). Only `Destroy`
  deletes an environment — and it stops a running one first.
- **Resume re-attaches.** `Resume` covers both ways a session can be
  parked: paused (unpause over the socket) and stopped (re-launch the
  daemon, which hands the backend the same `StateDir`). It takes no spec
  — the policy is the one already recorded, so a resume cannot widen what
  a human approved. Secrets are resolved again on every boot; values were
  never on disk. **Managed processes come back with it**: `claim()` carries
  the recorded list across, and the daemon replays the ones marked
  autostart that were not stopped on purpose.
- **The disk is bound to its approval digest.** `State.Digest` records
  the digest the environment was created under, and `claim()` refuses a
  start whose spec digests differently — with an error naming
  `sandbox resume` / `sandbox destroy`. This is what stops state written
  under a wide grant from being handed to a session approved under a
  narrow one; `Persist` is in the digest payload, so even dropping
  persistence is a mismatch rather than a silent delete.

## Editing a box that exists (`update.go`)

A policy is fixed for the life of a **boot**, not for the life of an
environment. `Update` is the difference: it moves an existing box onto a
newly approved policy and restarts it under that policy.

- **Why it restarts, and why that is not an implementation detail.** Both
  backends latch the run-phase egress allowlist on the first run-phase
  command and never lift it; secrets are injected as env at `Create`, and
  the mount is chosen there too. A policy change and a fresh instance are
  therefore the same event. There is deliberately no "apply the parts we
  can, live" path — a policy half in force is a policy nobody approved.
- **The approval token is a digest of the transition, not of the
  destination.** `Spec.UpdateDigest(prev)` folds in the session name and
  the previous policy's digest, so an approval to move *this* box *from
  here* cannot be replayed against another box, or against the same box
  after something else has already moved it. `State.Digest` still records
  the plain policy digest, because that is what binds the disk on every
  later boot.
- **Re-binding the disk is the whole point, and the one thing `claim`
  otherwise refuses.** `claim(root, spec, updating=true)` carries the box's
  durable bookkeeping over — `Created`, `Workspace`, `Provisioned`,
  `Processes` — and writes the new policy's digest as the binding. That is
  exactly the move the persistent branch refuses when nobody approved it,
  which is why the only caller is `Update`, and only after the transition
  digest checked out.
- **What a human is shown.** `Spec.RenderUpdate(prev, procs)` leads with the
  diff (`DiffSpecs`, and `Widens` for whether any change adds reach),
  because handed only the resulting policy nobody spots one new host in a
  list of nine. Then the part they cannot see at all: the disk carries
  everything written under the old policy into the new one, a dropped
  package stays installed on an existing disk, and autostarted processes
  will run under the new policy on the restart the update performs.
- **An update always needs approval**, including one that only takes reach
  away: the box it restarts is carrying old state into the new policy.
  There is no zero-grant fast path here.
- **Dropping `Persist` is refused** (`CheckUpdatable`). It would delete a
  disk on the next stop, and `destroy` is the only thing allowed to do that.
  The check is exported and called by every surface *before* it renders an
  approval summary, not merely before it applies one: a refusal found at
  apply time has already spent a human's attention on a screen describing
  something that cannot happen — and here, on a "disk is KEPT" line that this
  very edit would falsify. `Update` checks again anyway.
- **An ephemeral session survives its own update.** The stop half uses
  `stopKeeping` (the `keep` flag on the stop op), so the session dir — the
  `/app` workspace and the process records — is left in place for the boot
  that follows. An ordinary stop still deletes it. The box itself is rebuilt:
  `Provisioned` is cleared, since there is no disk for an earlier boot's
  installs to be on.
- The launcher appends the digests it moved between to the session log,
  which for a persistent environment is a durable answer to "when did this
  box's policy change, and to what?". `State.Updated` is the same fact in
  `state.json`.

### Editing what runs inside it

Three ops, none of them a grant:

- **`EditProcess`** changes what a process *is* — command, `ReadyPort`,
  `Autostart` — and touches nothing that is running. `StartProcess` could
  already override a recorded command, but only by running it, so it cannot
  edit a process that is currently up (it refuses, correctly) and cannot
  describe a change meant to take effect on the next boot. The reply carries
  the live state, which is how a caller learns a restart is owed.
- **`RestartProcess`** is the apply step, and the answer to "the code
  changed but the server is still the old one": a file written into `/app`,
  a mid-session install, an edited command. One op rather than stop + start,
  because it keeps the intent intact — a restarted process is *running*, not
  stopped-then-started, so `Stopped` is cleared and an autostart replay still
  brings it back.
- **Arming `Autostart` on a persistent environment needs
  `ConfirmAutostart`** (`daemon.checkAutostart`). That is the one process
  decision a human has to be asked about — agent-authored code running
  unattended on every boot, and already a line on that environment's
  approval screen. Disarming needs nothing, and neither does anything on a
  session that keeps no disk: there is no next boot to replay onto. The check
  is in the daemon rather than in each surface, for the same reason the MCP
  server checks the approval digest server-side.

## Invariants

- An `exec` can never widen the policy: every exec runs in `PhaseRun`
  under the instance's allowlist, decided at approval time. A phase is not
  a grant — it only selects among host sets the approved policy already
  contains — so there is no per-exec network escape hatch, by design. Runtime
  provisioning happens once at boot, before the socket serves — it is
  not an exec and takes no agent input. Package installs take agent
  input but only through the validated package-name alphabet
  (`toolchain.InstallCommand`), and they run either at boot from the
  digest-covered list or via the `install` op in a session whose
  approved policy already allows registries.
- A zero-grant session can never be escalated after start; an agent
  that wants network or secrets must preflight a new spec and get it
  approved.
- A command line built from argv goes through `ShellCommand` (shell.go),
  never `strings.Join(words, " ")`. The failure mode of joining is not a
  refused command but a *different* one, executed silently under the
  approved policy — the sandbox runs what it was told, so being told the
  wrong thing is the whole bug. Quoting is also implemented exactly once
  (`shQuote`): a second copy is how one caller ends up weaker than
  another.
- Durable guest state is bound to the digest that created it. A
  persistent environment records its approved digest and only that policy
  can re-attach; anything else is refused rather than re-approved, so
  state never crosses from one approval to another. `Update` is the single
  exception and is built as one: it re-binds the disk only after a human
  approved that specific transition, and it writes the new digest so every
  later boot is checked against the policy that was actually approved.
- A managed process is not a grant, and the one setting that comes close —
  autostart on a persistent environment — is gated in the daemon, not in
  the surfaces. Adding a per-process setting a human should be asked about
  means adding it there, or one client will be weaker than another.
- Secret **values** exist only in memory and in the daemon's process
  environment at spawn (`RUNANYWHERE_SECRET_<NAME>`, consumed and unset
  immediately) — never in `state.json`, argv, or the log. Only names are
  recorded.
- File ops never reach outside the workspace mount (see above); they
  are the only host-side file access the daemon performs for clients.
- Liveness is the daemon's `flock` on `daemon.lock` (liveness.go), never
  the recorded pid. A pid is only meaningful within the boot that assigned
  it, so after a host restart it can belong to an unrelated process — and
  a durable environment that wrongly reports itself running refuses to
  resume and cannot be stopped, which for a persistent box means the
  user's data is stranded. The kernel drops the lock however the daemon
  dies, and locks never survive a reboot, so both the pid-reuse and the
  restart cases are right by construction. The pid probe survives only as
  a fallback for when the lock cannot be consulted, and as diagnostics.
- One agent command at a time per session (`execQueue`): keeps output
  coherent and the vz backend's install→run firewall transition unraced.
  A caller that has to wait is told what it is waiting for. The only
  commands outside the queue are RunAnywhere's own read-only control
  probes (process liveness, process log tail).
- An exec finishes when its **foreground command** does. A process it
  leaves running cannot hold it open, cannot decide when it "finished",
  and cannot wedge the queue behind it (see [sandbox/vz](sandbox-vz.md)
  for the mechanism). What that process *can* do is outlive the exec —
  which is why the right way to start one is `start_process`, not a
  `nohup` an agent has to remember the shape of.
- A managed process grants nothing. It is absent from `ZeroGrant`,
  `Digest` and `Render`'s grant lines by design, because it can reach
  nothing an exec could not. The one thing it changed on the approval
  screen is what a *persistent* environment means: it can be given work
  that runs on every boot, and the idle line no longer promises a stop
  after 30 minutes flat.
- `state.json` writes are atomic (tmp + rename) so polling clients never
  see partial state.

Tests drive `RunDaemon` in-process against `sandboxtest` over a real
unix socket — no VM, no fork.
