# Known issue: a detached process can wedge a session's exec queue

**Status:** open, reproduced 2026-07-29 on the macOS vz backend
**Affects:** `internal/session` (daemon exec serialisation), `internal/sandbox/vz` (SSH exec), `internal/mcpserver` (inherits the fault with no recovery path)

A `sandbox exec` that launches a detached process can fail to return even
after the foreground command has finished and printed its output. Because
the session daemon runs one command at a time, the stuck exec holds
`execMu` and every later command in that session blocks silently — no
output, no error, no timeout. The only recovery is killing the host-side
client process by hand.

This breaks the canonical agent loop for any repo with a server in it:
*start the dev server, then curl it*. That loop is the thing the primary
user does with repo #500, so this is worth more than its cosmetic
appearance.

## Symptom

```
$ runanywhere sandbox exec work -- 'cd /app && nohup uv run uvicorn app.server:app --host 0.0.0.0 --port 8000 > /tmp/uvicorn.log 2>&1 & sleep 6; tail -20 /tmp/uvicorn.log'
INFO:     Started server process [1695]
INFO:     Application startup complete.
INFO:     Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)
        ← output arrives, then the command never returns
```

The server is genuinely up — `curl http://127.0.0.1:8000/` on the host
returns 200 over the forwarded port. Only the *client* is stuck. Any
subsequent `sandbox exec` in the same session then hangs with no output
at all, which is the worse half: the second command gives an agent
nothing to diagnose from.

## Reproduction

Session: `--runtime python+uv --registries --forward 8000`, workspace
`github.com/BenhamOT/dd-assistant`. Each case wrapped in `timeout N` so
the client self-terminates.

| # | Command backgrounded in the exec | Exec returns? |
|---|---|---|
| A | `nohup sleep 40 > /dev/null 2>&1 &` | yes, 1.3s |
| B | as A, plus `< /dev/null` | yes, 0.07s |
| C | `nohup uv run uvicorn … --port 8001 > /tmp/u2.log 2>&1 &` | **no** — killed at 30s |
| D | `nohup uv run python -c "time.sleep(300)" > /tmp/f.log 2>&1 &` | **no** — killed at 20s |
| E | `nohup python3 -m http.server 8124 > /tmp/e.log 2>&1 &` | yes, 3.1s |

D and E are the decisive pair. Both leave a long-lived process behind and
redirect stdout/stderr to a file; E returns immediately and D hangs. So
the trigger is **not** "the process is long-lived", "it holds a listening
socket", or "stdio was not redirected" — all three intuitions are wrong.
The trigger is `uv run` specifically, and by extension any launcher that
supervises its child the same way.

## Mechanism (verified in the guest)

`ps -eo pid,ppid,stat,wchan,comm` inside the VM, after case D's client was
killed:

```
   1769       1 S    do_poll.constprop.0  python3     ← case E: parent shell exited, reparented to init
   1775       1 S    do_wait              bash        ← case D: wrapper shell STILL ALIVE, blocked in wait()
   1776    1775 Sl   futex_wait_queue     uv
   1779    1776 S    hrtimer_nanosleep    python3
```

And its file descriptors:

```
/proc/1775/fd/1 -> pipe:[10744]     ← the SSH channel
/proc/1775/fd/2 -> pipe:[10745]
/proc/1776/fd/1 -> /tmp/f.log       ← uv redirected correctly
/proc/1779/fd/1 -> /tmp/f.log       ← so did python
```

The chain is:

1. RunAnywhere wraps every exec in a `bash -c` script (PATH, `cd /app`,
   `UV_PROJECT_ENVIRONMENT`, then the caller's command line).
2. In the `uv run` case that wrapper shell does not exit — it sits in
   `do_wait`, blocked waiting on its `uv` child. In case E the equivalent
   shell exits and the server reparents to init, which is why E returns.
3. The lingering shell still holds fd 1 and fd 2, which are the SSH
   channel's stdout/stderr pipes. `uv` and `python` redirected their own
   copies to the log file, so the *only* remaining holder is the shell.
4. sshd therefore never sends channel EOF, so the stdout/stderr copies in
   `runScript` ([internal/sandbox/vz/sshutil.go:129](../internal/sandbox/vz/sshutil.go:129))
   never finish and `session.Wait()` never returns.
5. `daemon.exec` ([internal/session/daemon.go:495](../internal/session/daemon.go:495))
   holds `execMu` across that entire call, so the session's exec queue is
   wedged for as long as the detached process lives.

What is **not** yet established: *why* bash stays in `wait()` for a
backgrounded `uv run` but not for a backgrounded `sleep` or `python3`.
That is the one open question, and it is the difference between a
targeted fix and a structural one. Both are probably worth doing anyway —
see below.

## Secondary defect: cancelled execs leak the wrapper shell

The daemon's client-disconnect handling is correct in the important
respect — the `io.Copy(io.Discard, conn)` / `cancel()` goroutine at
[daemon.go:486](../internal/session/daemon.go:486) fires, `runScript`
sends `ssh.SIGKILL` and closes the session, and `execMu` is released. The
session becomes usable again.

But the kill does not reach the wrapper shell. After three cancelled
execs the guest held three orphaned `bash → uv → uvicorn` trees, all
reparented to init:

```
   1690       1 S    do_wait              bash
   1692    1690 Sl   futex_wait_queue     uv
   1695    1692 Sl   ep_poll              uvicorn
   1746       1 S    do_wait              bash
   ...
```

For an ephemeral session this dies with the VM. For a `--persist`
environment that an agent lives in for weeks, it accumulates.

## Why this matters more than it looks

- **An agent cannot recover from it.** The workaround is killing a host
  process. Over MCP (`internal/mcpserver`) the agent has no host shell, so
  a wedged session is simply a dead session — and `sandbox_exec` calls
  after it return nothing an agent can act on, which violates the
  "every command has to fail with an error an agent can act on" bar in
  CLAUDE.md.
- **It is silent.** The first exec at least prints output before hanging.
  The second prints nothing. There is no "another command is running"
  message anywhere.
- **`uv` is not exotic.** It is one of the seven runtimes RunAnywhere
  provisions, and the recommended toolchain for modern Python repos. Any
  repo whose README says `uv run <server>` hits this.

## Suggested fixes

Roughly in order of value:

1. **Make the exec return when the foreground command exits.** Do not
   depend on channel EOF for completion. `session.Wait()` in
   `runScript` should be driven by the remote exit-status, with the
   stdout/stderr drain bounded separately — a detached grandchild
   holding a pipe must not be able to define when a command "finished".
2. **Give queued clients a legible error.** A blocked `execMu` should
   surface as "another command is running in session X" rather than a
   silent hang, on both the CLI and MCP surfaces. This is worth doing
   even after (1), because a genuinely long foreground command
   (`pytest`, a build) can queue others legitimately.
3. **Add a first-class detached exec.** An explicit background mode on
   the seam and the session protocol — output to a log the agent reads
   via `sandbox logs` or a file op — so "run the dev server" is a
   supported shape rather than something an agent has to smuggle past
   the exec model with `nohup`. This is the fix that actually serves the
   build/test/debug loop.
4. **Reap the wrapper shell on cancel.** Run the exec in its own process
   group and signal the group, so a cancelled exec does not leave a tree
   behind in a persistent environment.

Note that (1) and (3) interact: once detached execs are first-class, the
`nohup … &` shape becomes the unsupported path rather than the common
one, but it will still be what agents reach for out of habit, so it
should behave sanely regardless.

## Workaround today

Launch the server, let the client hang, then kill it from the host:

```bash
pkill -f 'runanywhere sandbox exec'
```

The daemon releases `execMu`, and the detached process survives — the
uvicorn started this way kept serving on the forwarded port for the rest
of the session. Wrapping the launch in `timeout 10 runanywhere sandbox
exec …` achieves the same thing without a second terminal.
