---
name: use-runanywhere
description: >
  Run code inside a local sandbox with RunAnywhere instead of on the
  host — snippets you wrote, an unaudited repo, a build or test suite, a
  dev server, or an agent needing scoped network and secrets. Use whenever
  executing something on the host would be a risk that cannot be taken
  back: unreviewed code, unfamiliar dependencies, anything wanting network
  or credentials. Covers execute_code, sessions and the approval flow,
  managed processes, and durable environments.
---

# Running code with RunAnywhere

RunAnywhere boots a local Linux environment — a VM on macOS, a rootless
container on Linux — with deny-by-default egress, no host filesystem
access beyond a directory a human approved, and secrets injected from the
OS keychain by name. Prefer it over the host for anything you
would not want run unsupervised on the operator's machine — code you just
wrote, someone else's repo, a dependency install, a server that opens a
port.

Requires the `runanywhere` binary (https://github.com/BenhamOT/run-anywhere).
The CLI is below; over MCP the same surface is a set of tools, named as they
come up.

## Fast path: zero-grant work

A session that asks for nothing — no repo dir, no network, no registries,
no packages, no secrets, no capabilities, no ports, and nothing kept after
it stops — is **zero-grant** and needs no approval. Use it for snippets,
scratch calculations, format conversions, throwaway checks:

    runanywhere sandbox start --name scratch --runtime python3
    runanywhere sandbox exec scratch -- python3 -c 'print(40+2)'

Runtimes: python3, python+uv, node, go, rust, ruby, bash. Over MCP this
whole shape is a single `execute_code` call — pass the runtime and the
code, get the output back, no round-trip to the human.

Nothing here reaches the network, so work needing a package or an API call
is not zero-grant and goes through approval below.

## Anything that needs access: preflight, then a human

1. `runanywhere sandbox preflight [<dir | github-url>] [flags] --json` —
   nothing boots; it returns `summary`, `digest`, `zero_grant`,
   `approval_required`, `approval_mode` and a ready-to-run
   `start_command`. A local dir is mounted read-write at
   `/app`; a GitHub URL is fetched (tarball, no git) to a cache dir, and
   the resolved dir is what approval binds to; with neither, the session
   gets a private scratch workspace. Flags declare what the work needs:
   - `--registries` — adds the runtime's package registries to the
     allowlist for the whole session, so installs work at any time. The
     firewall stays deny-by-default; the summary prints the exact hosts
   - `--pkg NAME` (repeatable) — propose dependencies; they install at
     boot via the runtime's package manager and ride the digest
   - `--allow host1,host2` — egress allowlist for every command
   - `--capability NAME` (repeatable) — a named bundle of scoped egress
     plus the secrets its connector reads, for an agent running *inside*
     the box. Rides the digest by name and by expansion
   - `--persist` — keep the environment's disk when it stops, so
     `sandbox resume` re-attaches to the same box with everything it
     installed. For a long-lived environment, not one-off work: it leaves
     a durable environment on the human's machine until `sandbox
     destroy`, so it
     rides the digest, and the disk is bound to that digest — a different
     policy cannot re-attach to it
   - `--forward P`, `--secret NAME`, `--runtime NAME`, `--setenv K=V`
     (never secret values — use `--secret`), `--idle DURATION`
2. **`approval_mode` tells you which flow this machine uses — read it,
   never guess or probe.**

   **`approval_mode: digest`** (the default): show `summary` to the human
   **verbatim** and ask for approval. Do not paraphrase away packages,
   secrets, capabilities, or network entries; the summary is the security
   boundary. A capability expands to hosts and secret names on the screen
   — show that expansion, not just the name. Only after an explicit yes,
   run the returned `start_command` (it carries `--approved=<digest>`). A
   digest mismatch means the policy changed since review: re-preflight,
   re-ask.

   **`approval_mode: gui`**: this machine requires the yes to happen in
   the human's own RunAnywhere window, not in this conversation. Raise the
   request and poll:

       runanywhere sandbox approval request <same args as preflight>
       runanywhere sandbox approval status <id> --wait 2m

   (over MCP: `request_approval`, then poll `approval_status` — it never
   waits, by design). Tell the human a request is waiting in their
   RunAnywhere window (`runanywhere ui`). Once approved, run the same
   `start_command` **promptly** — a yes is single-use and expires in
   minutes. Raise each policy once: never re-file one that is pending, and
   never re-raise one that was denied — the denial carries the human's
   reason; ask them what to change instead. An expired request usually
   means the window is not open; ask, don't loop.

3. Never answer an approval prompt yourself, never pipe `y`, never invent
   a digest, and never write into the approval queue's directory. If the
   human declines, stop.

The policy is fixed for the life of a boot, and nothing an exec does can
widen it. When the work turns out to need something the policy does not
allow — another host, a package in a no-registries session, a secret, a
forwarded port — do **not** start a second session or give up: change this
one's policy and have the human approve the change.

## Changing an existing box's policy

    runanywhere sandbox update work --allow api.github.com --dry-run
    # show the summary, get a yes, then run the printed command

`--dry-run` changes nothing and prints the diff, the resulting policy, the
approval digest and a ready-to-run command. Over MCP: `preflight_update`
then `sandbox_update`.

Three things to know, and to tell the human:

- **Only what you pass changes.** Everything you leave out stays as the box
  has it, so send just what moves. A repeatable flag replaces the list it
  names (`--pkg=` empty means none); `--repo` moves the mounted directory.
- **It restarts the box.** A policy only takes effect on a fresh sandbox. A
  `--persist` environment keeps its disk and its processes across the
  restart — autostart ones come back automatically, now under the new
  policy — and a session with no disk is rebuilt, its runtime and packages
  installed again, with the files at `/app` kept.
- **Approval is never skipped here**, not even for a change that only takes
  access away and not for a zero-grant session, because the box carries
  everything written under the old policy into the new one. The summary
  says so; show it verbatim like any other.

Dropping `--persist` is refused — that would delete a disk, and only
`sandbox destroy` may.

## Working in a session

    runanywhere sandbox exec work -- <command>      # output + exit code
    runanywhere sandbox logs work                   # session transcript
    runanywhere sandbox install work <pkg…>         # needs --registries

Each exec is a fresh shell in `/app`. The words after `--` are one
command's argv, so quoting is preserved and nothing is re-split: write
`-- python3 -c 'print(40+2)'` and it arrives intact. Shell syntax — pipes,
`&&`, redirects, globs — means asking for a shell:
`-- sh -c 'cd /app && pytest -q | tail -5'`.

Files move in and out of the workspace over MCP (`sandbox_write_file`,
`sandbox_read_file`, `sandbox_list_files`), workspace-scoped, 8 MB cap.
Read a failure, fix, re-exec — that loop is what a session is for.

## Anything that keeps running is a process, not an exec

An exec runs a command and waits for it to end. For a dev server, a
worker, or anything meant to stay up, do **not** wrap it in `nohup … &`
inside an exec — use a managed process:

    runanywhere sandbox process start work web --ready-port 8000 -- npm run dev
    curl http://127.0.0.1:8000/          # via --forward
    runanywhere sandbox process logs work web
    runanywhere sandbox process list work
    runanywhere sandbox process stop work web

It gets a name, its own log inside the guest, a status the guest is
actually asked for, and an off switch; it stays out of the session's
command queue, so execs still work while it runs, and the session will not
idle out while it is up. `process start` returns once the process has
proved it stayed up — if it died immediately you get its log back instead
of a false success. Over MCP: `start_process`, `stop_process`,
`list_processes`, `process_logs`.

This grants nothing new: a process runs the commands an exec could already
run, under the policy the human approved, so it needs no new preflight.
The one flag to ask a human about first is `--autostart`
(`autostart: true`), which runs that command again on **every boot** of a
`--persist` environment, unattended.

Switching `--autostart` **on** for a `--persist` environment needs
`--confirm-autostart` (`confirm_autostart: true`) as well — ask the human
first, then pass it. Switching it off needs nothing, and neither does
autostart on a session that keeps no disk.

Restarting a process by name (no command) keeps what it was recorded with
— command, ready port and autostart. Leave `autostart` out when you
restart one: sending `false` switches off a setting the human agreed to.

### Changing what a process runs

    runanywhere sandbox process edit work web -- npm run dev -- --port 9000
    runanywhere sandbox process restart work web

`edit` changes the record — command, `--ready-port`, `--autostart` — and
leaves the running process alone (it is also the only way to change a
process that is currently up; `start` refuses that). `restart` is what
applies it, and it is also how a running server picks up **changed code**:
a file you wrote to `/app`, or a package you just installed, is invisible
to a process that started before it. Over MCP: `edit_process`,
`restart_process`. Neither grants anything.

## Lifecycle

    runanywhere sandbox list           # status, and why anything stopped
    runanywhere sandbox pause work     # suspend the guest
    runanywhere sandbox resume work    # unpause, or boot a stopped --persist box
    runanywhere sandbox stop work      # --persist parks it; otherwise removed
    runanywhere sandbox destroy work   # the only thing that deletes a disk

`resume` needs no new approval — it reuses the policy already approved, and
nothing can widen. Clean up when done: `stop` for ordinary sessions,
`destroy` only when the human wants a durable environment gone for good.
