# internal/session — persistent sandbox sessions

A background daemon holds one VM across CLI invocations. Thus an agent
can boot once and then exec many times (build, test, read the failure,
try again), and does not pay a VM boot for each command. This package is
the engine behind `runanywhere sandbox …` and the MCP server. Both are
thin clients of it.

## Model

A session is a **fixed, user-approved policy** (`Spec`) plus a daemon
process that owns one `sandbox.Instance`:

- `Spec` — the policy. Its fields:
  - The name.
  - An optional repo directory, mounted read-write at `/app`. When it is
    absent, the daemon creates a private scratch **workspace** under the
    session directory and mounts that. The workspace lives and dies with
    the session.
  - An optional runtime (a toolchain from `internal/toolchain`,
    provisioned before any command).
  - Optional **packages**. The package manager of the runtime installs
    them at boot, in the provision phase. This is how an agent proposes
    dependencies.
  - The egress allowlist.
  - `AllowRegistries` — tells if package registries are reachable, for
    the full session. An interactive session can install at any point, so
    registry access is a declared and approved property. The daemon does
    not infer it for each command. `RegistryHosts()` expands it to the
    exact hosts, which go on the summary and into the digest.
  - **Capabilities** — named sets of scoped egress and secrets, for an
    agent that runs inside the box. See `internal/capability`.
  - Forwarded guest ports.
  - Secret *names*.
  - Extra `$`-expanded environment.
  - **Persistence** (`Persist`) — keeps the guest disk when the session
    stops, so a durable environment can resume and does not need a
    rebuild.
  - The idle timeout, and an optional hard lifetime limit
    (`MaxAgeSeconds`).

  `EffectiveHosts()` / `EffectiveSecretNames()` fold the expansion of
  each capability into the enforced egress allowlist and the injected
  secrets. Thus the hosts of a capability are truly what the firewall
  limits the box to. `Validate()` makes `AllowHosts` and `Capabilities`
  canonical **in place** (see [egress](egress.md)), so a different
  spelling is never read as a policy change. It also rejects wildcard
  hosts, which no backend can enforce yet (session-wide).
- `Spec.Digest()` — sha256 over the fields that matter for approval:
  everything except the name, the timeouts, and the runtime, because
  those grant no capability. Packages, capabilities, AND persistence ARE
  covered. Capabilities go in by name and by their expanded hosts and
  secrets, so a change to what a capability grants causes a new approval.
  `sandbox preflight` reports the digest, the human approves the rendered
  summary, and `sandbox start --approved=<digest>` refuses a mismatch.
  For a persistent environment the digest has a second function: the
  guest disk is *bound* to it, so no other policy can attach again (see
  Lifecycle).
- `Spec.ZeroGrant()` — true when the spec asks for nothing that a human
  could approve: no repo directory, no egress, no registries, no
  packages, no secrets, no capabilities, no forwarded ports, and nothing
  that outlives the session (`Persist`). Zero-grant sessions start
  **without the digest ceremony** (CLI and MCP the same). Everything
  above zero-grant keeps the full ceremony. This is what makes the
  code-interpreter shape (`execute_code` over MCP) one tool call.
- `Spec.Render()` — the human approval summary. It is the single source
  of what a human sees before a session gets its policy. `Validate`
  protects the summary at the source: secret names and `SetEnv` keys must
  be environment-variable names, and `SetEnv` values and `RepoDir` refuse
  control and invisible characters (Cc/Cf/Zl/Zp — newlines that make
  false rows, ANSI escapes that write over them, bidi overrides that
  reverse them). `RepoDir` must also be stable under `filepath.Clean`
  and has a length limit. This is the same logic that `egress.canonName`
  applies to hostnames, extended to the other fields on the same screen —
  closed once, for the terminal, MCP, and GUI together.
- `ValidateName` — the session-name alphabet, exported as a guard. A name
  becomes a directory, a socket path, and a URL segment. Thus each
  surface that changes caller input into a session path calls this before
  it touches the filesystem. `InfoFor` is `List` for one name — liveness
  from the daemon's flock, with zero daemon contact — and the disk-only
  routes of the UI are built on it.

## Anatomy

```
<root>/<name>/            root = UserCacheDir/runanywhere/sessions,
  state.json              can change via RUNANYWHERE_SESSION_ROOT
  daemon.sock             (keep it short: unix socket paths stop at ~104 bytes)
  daemon.lock             flock held by the daemon that runs = liveness
  session.log
  workspace/              only for sessions with no repo: the dir at /app
  vm/                     only for Persist sessions: the backend's durable
                          state (guest disk + the key that reaches it),
                          given to the backend as sandbox.Spec.StateDir
```

`Start` (launch.go) is also where the **approval gate** lives — once, for
each surface, in a fixed order: `Validate` → digest match
(`StartOptions.Approved` must equal the digest of the spec for anything
above zero-grant; the surfaces put their own words around
`ErrNeedsApproval`) → GUI-record consumption, if that option is on
(`approval.require_gui` in the user's config.json makes `Start` spend a
queue record whose digest AND summary match this policy byte for byte —
`internal/approval/queue`, `docs/approval.md`) → `claim` → spawn.
`Resumed` and `Update` are the exceptions: nothing gets wider on a
resume, and an update carries its own transition approval. The record is
spent before the daemon spawns, so a boot-crash loop cannot use one yes
again.

`Start` then claims the name with `claim()`. That function removes an old
directory whose pid is dead, but attaches again to a persistent
environment instead of removal — see Lifecycle. `Start` writes
`state.json` and spawns the same binary as a detached process — the
hidden `sandbox-daemon` command — with stdout and stderr pointed at
`session.log`. Then it polls the state and the socket until they are
ready, and streams the boot progress.

`RunDaemon` (daemon.go) creates the workspace if necessary, boots the VM,
provisions the runtime of the spec (fixed setup commands that RunAnywhere
wrote, run in `sandbox.PhaseProvision`), and installs the approved
packages the same way (a command that `internal/toolchain` builds from
the digest-covered list — the session's own policy, including a
zero-grant deny-all, applies to everything after). It forwards the ports,
then serves a JSON-lines protocol on the unix socket: one request for
each connection (`ping`, `exec`, `install`, `pause`, `resume`, `stop`,
`write_file`, `read_file`, `list_files`, `start_process`, `stop_process`,
`list_processes`, `process_logs`). Exec output streams back as base64
frames that end in a `done` frame with the exit code.

A resumed environment skips provisioning fully: `State.Provisioned`
records what its disk already carries, so the runtime setup and the
boot-time installs run once, not on each boot. This also keeps a
long-lived box out of the wider egress of the provision phase. The
`install` op runs the package manager of the runtime for an install in
the middle of a session. The daemon refuses it unless the session was
approved with `AllowRegistries` — that grant already covers installs;
anything else would make the policy wider. It runs in `PhaseRun` like
each other agent-driven command, because a registries-approved session
already has the registry hosts in its run-phase allowlist and needs no
extra reach. Clients (client.go) serve both `cmd/runanywhere` and
`internal/mcpserver`.

The file ops are host-side IO on the workspace mount — the same bytes
that the guest sees at `/app`. Each transfer has an 8 MB limit and stays
strictly on the mount: `hostPath`/`resolveUnder` refuse absolute paths,
`..`, and symlinks whose resolved target is outside (guest code can put
those in `/app`). The functions resolve the path one component at a time.

### Command lines and quoting (shell.go)

A command crosses the socket as **one string**, because one string is
what the guest's shell runs. That agrees with MCP, whose `command`
argument is a shell command line by definition and passes through
unchanged. It does not agree with a CLI, which gets a real argv —
everything after `--`.

`ShellCommand(words)` is the adapter, and the only supported way to build
a command line from argv. It quotes each word (with `shQuote`, the single
escape primitive, shared with the process scripts that RunAnywhere
wrote), so the guest shell splits the line back into exactly the words
given. Words that contain nothing a shell could read as syntax stay bare.
Thus transcripts and queue notices still read like the command that a
person typed, not like an escape bug.

A join of argv with plain spaces — which `sandbox exec` and
`process start` both did before the repair — does not fail. It runs a
*different* command, without a message: `bash -c 'echo one; echo two'`
flattens to the line `bash -c echo one; echo two`, which the shell reads
as `bash -c echo` with `$0="one"`, followed by two unrelated commands.
The README's own `python3 -c 'print(40+2)'` example was a guest syntax
error for the same reason. Each function that builds a command line from
words belongs here. `shell_test.go` sends the result through a real
`/bin/sh` and back; it does not only examine the string, because the
property under test is what the shell does with it.

The other caller is `makeSessionPreflight` in `cmd/runanywhere`, which
prints the `sandbox start` command that a human gets after approval of a
summary. A repo directory or a `--setenv` value can contain spaces, so
that command is built as an argv and quoted the same way. An approval
screen whose command cannot be pasted is the same defect as one whose
command boots a different session.

### The exec queue

One agent command at a time (`execQueue`, daemon.go): this keeps the
output coherent, and keeps the backend's provision→run firewall
transition free of races. The queue itself is legitimate — a real
`pytest` run makes the next command wait — so the queue was not the
fault; **silence about it** was. A busy queue now sends the client that
waits a notice that names what holds it and for how long (`another
command is running in session "work" (started 4m ago: pytest -q)`)
before the wait starts. Thus an agent that stops on its own timeout still
has something to report, not an empty result. The wait itself has no
limit, and this is intentional: each hard limit either breaks a
legitimate long build or is too long to mean anything, and both surfaces
already have their own cancellation (a client that disconnects cancels
the guest command).

Two things run **outside** the queue, and this is intentional: the
liveness probe of a managed process, and its log tail. "Does my process
run?" is asked exactly when the queue is busy, and it must get an answer
then. Both are RunAnywhere-written, read-only, take no agent input except
a validated process name, and reach no network. The vz backend protects
its firewall latch with a mutex, so parallel `Exec` calls cannot race it.

## Managed processes (process.go)

An `exec` runs a command and waits for its end. A dev server, a worker,
or a scheduled job is the opposite — it is supposed to continue — and
when it hides inside an exec as `nohup … &`, nothing stays behind that
knows it exists. A **managed process** is that record:

- `start_process` launches it under `setsid`, with stdin from
  `/dev/null` and stdout and stderr to its own log file. It takes the
  exec queue only for the launch. It waits a moment and probes before it
  reports success, so "it started" and "it stayed up" are not the same
  claim. A process that exits immediately comes back as an error that
  carries its log. `ReadyPort` adds the third claim — "it listens" — with
  a wait of up to 30 s for the port. Thus the loop this exists for (start
  the server, *then* curl it) does not race the bind. A port that never
  opens is reported, and the process stays up: it runs, and a kill would
  throw away the log that explains it. The port check must not depend on
  guest tooling: it tries `ss`/`netstat` and falls back to
  `/proc/net/tcp{,6}` with grep alone, because the linuxns base image
  carries neither tool — before the fallback (2026-08-29), `--ready-port`
  failed on that backend for every server that was in fact listening.
- **State lives in `state.json`** (`State.Processes`): the name, the
  command line, the log path, the autostart setting, and a mark if it was
  stopped on purpose. The record outlives the daemon, and that is what
  lets a resumed environment bring its work back.
- **A restart by name restores the recorded process.** A `start` with no
  command, on a process the session already knows, uses its recorded
  command line, its `ReadyPort`, *and* its `Autostart` — the caller
  operates a switch; it does not describe a new process. That is why the
  autostart argument is a `*bool` all the way down (CLI `fs.Visit`, MCP
  field, `request.Autostart`): a plain bool cannot keep "I said nothing"
  and "I said off" apart. Until 2026-07-29 the second reading won, so a
  crashed server that came back by name silently stopped its replay on
  the next boot. An explicit `--autostart=false` / `"autostart": false`
  is how you turn it off.
- **Liveness is always a probe, never a remembered pid.** The launcher
  writes the session id of the process to
  `/dev/shm/runanywhere-processes/<name>.pid` — a tmpfs, so it cannot
  survive a reboot; the same logic as the daemon's `flock`. The probe
  also checks that the pid is still a session leader under its own
  number, which makes a recycled pid harmless. The log goes the other
  way: `$HOME/.runanywhere/processes/<name>.log`, on the guest's own disk
  (not the `/app` mount, for the same reason toolchain state stays off
  it). Thus it survives a stop and answers "what happened before it went
  down?" after a resume.
- **The states**: `running`; `stopped` (on purpose — and it stays that
  way across a resume, which is what makes stop an off switch); `exited`
  (no person stopped it and it is gone: it crashed or completed);
  `unknown` (the box is paused, so the probe has nothing to report).
- `stop_process` signals the whole session — `kill -TERM -<sid>` then
  `pkill -s`, then KILL if necessary — so it reaches the children that a
  server forks. It keeps the record, so `start_process` can bring the
  process back by name alone.
- **Autostart** replays a process on each boot
  (`startAutostartProcesses`, run before the socket serves, so a resumed
  box already serves when `sandbox resume` returns).

**A managed process is not a grant.** It runs the commands that an exec
could already run, under the same approved policy — same egress, same
secrets, same mount, same phase. Thus nothing about it enters
`ZeroGrant`, `Digest`, or the flag lists. Autostart is the one place that
needed a decision, not a default: it means agent-written code, made
*after* approval, runs on each boot with no human present. It makes
nothing wider, but it is a new fact about the environment. Thus it is (a)
**opt-in for each process**, (b) named on the approval screen of each
persistent environment ("it can be given named long-running processes …
any marked to autostart run again every time it boots"), and (c) written
to the log, by name, on each boot that replays one. That is the same
choice of legibility over convenience that `--persist` made.

## Lifecycle

- **Idle timeout** — `Idle()` (default 30 min). When there is **no client
  activity and no managed process that runs**, the daemon removes the VM
  and the session directory (a persistent environment is parked instead —
  see below). The second half matters: the timer used to measure client
  contact alone, so a box that quietly served traffic on a forwarded port
  looked exactly like an unused one, and was stopped under the process it
  existed to run. When the timer fires with work still in the box, the
  daemon says so in the session log and starts the timer again. A failed
  probe keeps the box up, and does not kill a process that may be alive —
  max-age still limits it in each case. A *paused* box runs nothing, so
  it idles out as before.

  "Client activity" is classified **for each op, as data**: `opTable` in
  daemon.go carries each socket op's handler and its idle classification
  side by side, so the two cannot drift. Work counts: exec, install, the
  file ops (an agent that reads results out of `/app` for 40 minutes is
  at work), the process verbs, and resume. Observation does not count:
  `ping`, `list_processes`, and `process_logs` reset nothing, so a UI or
  an agent that polls status cannot keep a box alive by accident — and
  `pause` does not count either, because to pause and walk away *is* the
  walk away. An activity op touches the timer on the way in and on the
  way out, so the full duration of a long exec is activity.
  `TestOpActivityClassification` locks the table.
- **Max age** — a `MaxAge()` above 0 limits the total lifetime, whatever
  the activity (default: none). This is the ceiling on "agents can start
  VMs freely". Persistence does not loosen it, and a process that runs
  does not either: a hard limit stays hard.
- **Why it stopped** — each shutdown records `State.StopReason`
  (`requested`, `idle`, `max-age`, `terminated`), which `sandbox list`
  prints. For an environment whose job was to keep something up, "why is
  my thing off?" is the first question, and it must not need a log
  search.
- **Clean stop** — the `stop` op. The daemon closes the instance and
  removes its directory fully. Nothing survives a session that stopped
  cleanly (sessions have no data mounts; the repo directory — or the
  scratch workspace, deleted with the session directory — is the only
  shared state).
- **Pause / resume** — `pause` stops the guest's vCPUs (nothing runs,
  nothing is lost) and `resume` restarts them. Both go through the exec
  queue, so a command in flight completes first. An exec against a paused
  session gets a clear error, and does not block on stopped vCPUs. The
  same applies to installs, process start and stop, and process logs.
  A **forwarded port** is the one part of a paused session that the
  outside can still reach, and it sits below this layer, in the backend.
  Thus the daemon's paused flag cannot protect it — the backend does
  (`docs/sandbox-vz.md`). This matters because a connection that went
  into a frozen guest used to destroy the backend's connection to it.
  That took each exec and probe with it, and left a session that reported
  `ready` and answered nothing. Resume is the session layer's only repair
  for that. That is why `sandbox.Instance.Resume` must give back a usable
  instance, not only an unpaused one.
- **Crash** — the state directory stays; `List` reports it `dead`, `Stop`
  removes it, and a `Start` on the same name claims it again. A
  persistent environment is never removed this way: `Stop` marks it
  `stopped` and keeps the disk, so a crashed daemon costs a boot, not the
  environment.
- **Host restart** — the same path, and it has to be, because a durable
  environment must outlive one. `Resume` attaches again and the guest
  disk replays its journal (the persistence case of `selftest` plus a
  `kill -9` of the daemon is the same shape, and is how this is checked).
- **Client disconnect in the middle of an exec** — the daemon cancels the
  exec (it kills the guest command), and does not jam the session.

### Persistent environments (`Persist`)

A persistent session is a durable box, not a scratch VM: its guest disk
lives in `<root>/<name>/vm` and outlives each stop.

- **A stop parks; it does not delete.** `shutdown` closes the instance,
  keeps the directory, and records `StatusStopped`. `List` reports
  `stopped` (different from `dead`, which really is wreckage). Only
  `Destroy` deletes an environment — and it stops one that runs first.
- **A resume attaches again.** `Resume` covers both ways a session can be
  parked: paused (unpause over the socket) and stopped (launch the daemon
  again, which gives the backend the same `StateDir`). It takes no spec —
  the policy is the one already recorded, so a resume cannot make wider
  what a human approved. Secrets are resolved again on each boot; the
  values were never on disk. **Managed processes come back with it**:
  `claim()` carries the recorded list across, and the daemon replays the
  ones marked autostart that were not stopped on purpose.
- **The disk is bound to its approval digest.** `State.Digest` records
  the digest that the environment was created under, and `claim()`
  refuses a start whose spec digests differently — with an error that
  names `sandbox resume` / `sandbox destroy`. This is what stops state
  written under a wide grant from going to a session approved under a
  narrow one. `Persist` is in the digest payload, so a drop of
  persistence is also a mismatch, not a silent delete.

## Editing a box that exists (`update.go`)

A policy is fixed for the life of a **boot**, not for the life of an
environment. `Update` is the difference: it moves a box that exists onto
a policy with a new approval, and restarts the box under that policy.

- **Why it restarts, and why that is not an implementation detail.** Both
  backends latch the run-phase egress allowlist on the first run-phase
  command and never lift it. Secrets go in as environment at `Create`,
  and the mount is chosen there too. A policy change and a new instance
  are thus the same event. There is no "apply the parts we can, live"
  path, and this is intentional — a policy half in force is a policy that
  nobody approved.
- **The approval token is a digest of the transition, not of the
  destination.** `Spec.UpdateDigest(prev)` folds in the session name and
  the digest of the previous policy. Thus an approval to move *this* box
  *from here* cannot be used against another box, or against the same box
  after something else moved it. `State.Digest` still records the plain
  policy digest, because that is what binds the disk on each later boot.
- **To re-bind the disk is the whole point, and the one thing that
  `claim` otherwise refuses.** `claim(root, spec, updating=true)` carries
  the durable records of the box across — `Created`, `Workspace`,
  `Provisioned`, `Processes` — and writes the digest of the new policy as
  the binding. That is exactly the move that the persistent branch
  refuses when nobody approved it. That is why the only caller is
  `Update`, and only after the transition digest passed.
- **What a human sees.** `Spec.RenderUpdate(prev, procs)` starts with the
  diff (`DiffSpecs`, and `Widens` for the question "does any change add
  reach"), because nobody finds one new host in a list of nine when they
  only get the result policy. Then the part they cannot see at all: the
  disk carries everything written under the old policy into the new one,
  a dropped package stays installed on a disk that exists, and
  autostarted processes will run under the new policy on the restart that
  the update performs.
- **An update always needs approval**, also one that only removes reach:
  the box that restarts carries old state into the new policy. There is
  no zero-grant fast path here.
- **A drop of `Persist` is refused** (`CheckUpdatable`). It would delete
  a disk on the next stop, and `destroy` is the only operation with
  permission to do that. The check is exported, and each surface calls it
  *before* it renders an approval summary, not only before it applies
  one. A refusal found at apply time has already spent a human's
  attention on a screen that describes something that cannot happen —
  and here, on a "disk is KEPT" line that this exact edit would make
  false. `Update` checks again in each case.
- **An ephemeral session survives its own update.** The stop half uses
  `stopKeeping` (the `keep` flag on the stop op), so the session
  directory — the `/app` workspace and the process records — stays in
  place for the boot that follows. A normal stop still deletes it. The
  box itself is built again: `Provisioned` is cleared, because there is
  no disk that holds the installs of an earlier boot.
- The launcher appends the digests it moved between to the session log.
  For a persistent environment that is a durable answer to "when did the
  policy of this box change, and to what?". `State.Updated` is the same
  fact in `state.json`.

### Editing what runs inside it

Three ops, and none of them is a grant:

- **`EditProcess`** changes what a process *is* — the command,
  `ReadyPort`, `Autostart` — and touches nothing that runs.
  `StartProcess` could already replace a recorded command, but only
  through a run. Thus it cannot edit a process that is up (it refuses,
  correctly), and it cannot describe a change meant for the next boot.
  The reply carries the live state, and that is how a caller learns that
  a restart is owed.
- **`RestartProcess`** is the apply step, and the answer to "the code
  changed but the server is still the old one": a file written into
  `/app`, an install in the middle of a session, an edited command. It is
  one op, not stop + start, because it keeps the intention intact — a
  restarted process is *running*, not stopped-then-started. Thus
  `Stopped` is cleared, and an autostart replay still brings it back.
- **To turn `Autostart` on for a persistent environment needs
  `ConfirmAutostart`** (`daemon.checkAutostart`). That is the one process
  decision that a human must be asked about — agent-written code that
  runs with no person present on each boot, and already a line on that
  environment's approval screen. To turn it off needs nothing, and no
  process on a session that keeps no disk needs it: there is no next boot
  to replay onto. The check is in the daemon, not in each surface, for
  the same reason that the MCP server checks the approval digest on the
  server side.

## Invariants

- An `exec` can never make the policy wider: each exec runs in `PhaseRun`
  under the allowlist of the instance, decided at approval time. A phase
  is not a grant — it only selects between host sets that the approved
  policy already contains — so there is no network escape door for one
  exec, by design. Runtime provisioning happens once at boot, before the
  socket serves — it is not an exec and takes no agent input. Package
  installs take agent input, but only through the validated package-name
  alphabet (`toolchain.InstallCommand`). They run either at boot from the
  digest-covered list, or through the `install` op in a session whose
  approved policy already permits registries.
- A zero-grant session can never get more after the start. An agent that
  wants network or secrets must preflight a new spec and get approval for
  it.
- A command line built from argv goes through `ShellCommand` (shell.go),
  never `strings.Join(words, " ")`. The failure mode of a plain join is
  not a refused command but a *different* one, run silently under the
  approved policy — the sandbox runs what it was told, so a wrong
  instruction is the whole bug. The quote logic is also implemented
  exactly once (`shQuote`): a second copy is how one caller becomes
  weaker than another.
- Durable guest state is bound to the digest that created it. A
  persistent environment records its approved digest, and only that
  policy can attach again. Everything else gets a refusal, not a new
  approval, so state never crosses from one approval to another. `Update`
  is the single exception and is built as one: it re-binds the disk only
  after a human approved that specific transition, and it writes the new
  digest, so each later boot is checked against the policy that got the
  approval.
- A managed process is not a grant, and the one setting that comes close
  — autostart on a persistent environment — has its gate in the daemon,
  not in the surfaces. If you add a per-process setting that a human must
  be asked about, add it there, or one client will be weaker than
  another.
- Secret **values** exist only in memory and in the daemon's process
  environment at spawn (`RUNANYWHERE_SECRET_<NAME>`, read and removed
  immediately) — never in `state.json`, argv, or the log. Only the names
  are recorded.
- File ops never reach outside the workspace mount (see above). They are
  the only host-side file access that the daemon does for clients.
- Liveness is the daemon's `flock` on `daemon.lock` (liveness.go), never
  the recorded pid. A pid has meaning only inside the boot that assigned
  it, so after a host restart it can belong to an unrelated process — and
  a durable environment that incorrectly reports that it runs refuses to
  resume and cannot be stopped, which for a persistent box strands the
  user's data. The kernel drops the lock however the daemon dies, and
  locks never survive a reboot, so both the pid-reuse case and the
  restart case are correct by construction. The pid probe stays only as a
  fallback for when the lock cannot be read, and for diagnostics.
- One agent command at a time for each session (`execQueue`): this keeps
  the output coherent and the vz backend's install→run firewall
  transition free of races. A caller that must wait is told what it waits
  for. The only commands outside the queue are RunAnywhere's own
  read-only control probes (process liveness, process log tail).
- An exec is complete when its **foreground command** is. A process that
  it leaves behind cannot hold it open, cannot decide when it "completed",
  and cannot jam the queue behind it (see [sandbox/vz](sandbox-vz.md) for
  the mechanism). What that process *can* do is outlive the exec — and
  that is why the correct way to start one is `start_process`, not a
  `nohup` whose shape an agent has to remember.
- A managed process grants nothing. It is absent from `ZeroGrant`,
  `Digest`, and the grant lines of `Render`, by design, because it can
  reach nothing that an exec could not. The one thing it changed on the
  approval screen is what a *persistent* environment means: it can get
  work that runs on each boot, and the idle line no longer promises a
  stop after a flat 30 minutes.
- `state.json` writes are atomic (tmp + rename), so a client that polls
  never sees partial state.

Tests drive `RunDaemon` in-process against `sandboxtest`, over a real
unix socket — no VM, no fork.
