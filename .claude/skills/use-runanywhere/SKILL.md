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
access except a directory that a human approved, and secrets injected
from the OS keychain by name. Use it in place of the host for everything
that you would not run without supervision on the operator's machine —
code you just wrote, an other person's repo, a dependency install, a
server that opens a port.

The skill needs the `runanywhere` binary
(https://github.com/BenhamOT/run-anywhere). The CLI is below. Over MCP,
the same surface is a set of tools, named where they apply.

## Fast path: zero-grant work

A session that asks for nothing — no repo directory, no network, no
registries, no packages, no secrets, no capabilities, no ports, and
nothing kept after it stops — is **zero-grant** and needs no approval.
Use it for snippets, scratch calculations, format conversions, and
throwaway checks:

    runanywhere sandbox start --name scratch --runtime python3
    runanywhere sandbox exec scratch -- python3 -c 'print(40+2)'

Runtimes: python3, python+uv, node, go, rust, ruby, bash. Over MCP this
full shape is one `execute_code` call — pass the runtime and the code,
get the output back, with no round trip to the human.

Nothing here reaches the network. Thus work that needs a package or an
API call is not zero-grant, and goes through the approval flow below.

## Anything that needs access: preflight, then a human

1. `runanywhere sandbox preflight [<dir | github-url>] [flags] --json` —
   nothing boots. It returns `summary`, `digest`, `zero_grant`,
   `approval_required`, `approval_mode`, and a `start_command` that is
   ready to run. A local directory mounts read-write at `/app`. A GitHub
   URL is fetched (tarball, no git) to a cache directory, and the
   approval binds to the resolved directory. With neither, the session
   gets a private scratch workspace. The flags declare what the work
   needs:
   - `--registries` — adds the package registries of the runtime to the
     allowlist for the full session, so installs work at any time. The
     firewall stays deny-by-default; the summary prints the exact hosts
   - `--pkg NAME` (repeatable) — proposes dependencies; they install at
     boot through the package manager of the runtime, and go into the
     digest
   - `--allow host1,host2` — the egress allowlist for each command
   - `--capability NAME` (repeatable) — a named set of scoped egress plus
     the secrets that its connector reads, for an agent that runs
     *inside* the box. It goes into the digest by name and by expansion
   - `--persist` — keeps the disk of the environment when it stops, so
     `sandbox resume` attaches to the same box again, with everything it
     installed. This is for a long-lived environment, not one-off work:
     it leaves a durable environment on the human's machine until
     `sandbox destroy`. Thus it goes into the digest, and the disk is
     bound to that digest — a different policy cannot attach to it
   - `--forward P`, `--secret NAME`, `--runtime NAME`, `--setenv K=V`
     (never secret values — use `--secret`), `--idle DURATION`
2. **`approval_mode` tells you which flow this machine uses — read it.
   Never guess and never probe.**

   **`approval_mode: digest`** (the default): show `summary` to the human
   **exactly as returned** and ask for approval. Do not remove packages,
   secrets, capabilities, or network entries with a paraphrase; the
   summary is the security boundary. A capability expands to hosts and
   secret names on the screen — show that expansion, not only the name.
   Only after an explicit yes, run the returned `start_command` (it
   carries `--approved=<digest>`). A digest mismatch means that the
   policy changed after the review: do the preflight again, and ask
   again.

   **`approval_mode: gui`**: this machine requires that the yes happens
   in the human's own RunAnywhere window, not in this conversation. Raise
   the request and poll:

       runanywhere sandbox approval request <same args as preflight>
       runanywhere sandbox approval status <id> --wait 2m

   (over MCP: `request_approval`, then poll `approval_status` — it never
   waits, by design). Tell the human that a request waits in their
   RunAnywhere window (`runanywhere ui`). After approval, run the same
   `start_command` **immediately** — a yes is single-use and expires in
   minutes. Raise each policy once: never file one that is pending a
   second time, and never raise one that was denied again — the denial
   carries the human's reason; ask them what to change instead. An
   expired request usually means that the window is not open. Ask; do
   not loop.

3. Never answer an approval prompt yourself, never pipe `y`, never invent
   a digest, and never write into the directory of the approval queue. If
   the human declines, stop.

The policy is fixed for the life of a boot, and nothing that an exec does
can make it wider. When the work turns out to need something that the
policy does not permit — an other host, a package in a no-registries
session, a secret, a forwarded port — do **not** start a second session,
and do not stop: change the policy of this one, and have the human
approve the change.

## Changing the policy of a box that exists

    runanywhere sandbox update work --allow api.github.com --dry-run
    # show the summary, get a yes, then run the printed command

`--dry-run` changes nothing. It prints the diff, the result policy, the
approval digest, and a command that is ready to run. Over MCP:
`preflight_update`, then `sandbox_update`.

Know these three things, and tell them to the human:

- **Only what you pass changes.** Everything that you leave out stays as
  the box has it, so send only what moves. A repeatable flag replaces the
  list that it names (an empty `--pkg=` means none); `--repo` moves the
  mounted directory.
- **It restarts the box.** A policy only applies on a new sandbox. A
  `--persist` environment keeps its disk and its processes across the
  restart — autostart ones come back automatically, now under the new
  policy. A session with no disk is built again, with its runtime and
  packages installed again, and with the files at `/app` kept.
- **Approval is never skipped here** — not for a change that only removes
  access, and not for a zero-grant session, because the box carries
  everything written under the old policy into the new one. The summary
  says so; show it exactly as returned, like each other summary.

A drop of `--persist` is refused — that would delete a disk, and only
`sandbox destroy` may do that.

## Working in a session

    runanywhere sandbox exec work -- <command>      # output + exit code
    runanywhere sandbox logs work                   # session transcript
    runanywhere sandbox install work <pkg…>         # needs --registries

Each exec is a new shell in `/app`. The words after `--` are one
command's argv, so the quotes stay correct and nothing is split again:
write `-- python3 -c 'print(40+2)'` and it arrives complete. Shell syntax
— pipes, `&&`, redirects, globs — means asking for a shell:
`-- sh -c 'cd /app && pytest -q | tail -5'`.

Files move in and out of the workspace over MCP (`sandbox_write_file`,
`sandbox_read_file`, `sandbox_list_files`), with a workspace scope and an
8 MB limit. Read a failure, repair it, exec again — that loop is what a
session is for.

## Anything that keeps running is a process, not an exec

An exec runs a command and waits for its end. For a dev server, a worker,
or anything meant to stay up, do **not** put it in `nohup … &` inside an
exec — use a managed process:

    runanywhere sandbox process start work web --ready-port 8000 -- npm run dev
    curl http://127.0.0.1:8000/          # via --forward
    runanywhere sandbox process logs work web
    runanywhere sandbox process list work
    runanywhere sandbox process stop work web

The process gets a name, its own log inside the guest, a status that
comes from a real question to the guest, and an off switch. It stays out
of the command queue of the session, so execs continue to work while it
runs, and the session will not idle out while it is up. `process start`
returns after the process has shown that it stayed up — if it died
immediately, you get its log back, not a false success. Over MCP:
`start_process`, `stop_process`, `list_processes`, `process_logs`.

This grants nothing new: a process runs the commands that an exec could
already run, under the policy that the human approved, so it needs no new
preflight. The one flag to ask a human about first is `--autostart`
(`autostart: true`), which runs that command again on **every boot** of a
`--persist` environment, with no person present.

To turn `--autostart` **on** for a `--persist` environment also needs
`--confirm-autostart` (`confirm_autostart: true`) — ask the human first,
then pass it. To turn it off needs nothing, and autostart on a session
that keeps no disk needs nothing either.

A restart of a process by name (with no command) keeps what its record
holds — the command, the ready port, and autostart. Leave `autostart` out
when you restart one: to send `false` turns off a setting that the human
agreed to.

### Changing what a process runs

    runanywhere sandbox process edit work web -- npm run dev -- --port 9000
    runanywhere sandbox process restart work web

`edit` changes the record — the command, `--ready-port`, `--autostart` —
and does not touch the process that runs (it is also the only way to
change a process that is up; `start` refuses that). `restart` applies the
change, and it is also how a server that runs picks up **changed code**:
a file that you wrote to `/app`, or a package that you just installed, is
invisible to a process that started before it. Over MCP: `edit_process`,
`restart_process`. Neither one grants anything.

## Lifecycle

    runanywhere sandbox list           # status, and why anything stopped
    runanywhere sandbox pause work     # suspend the guest
    runanywhere sandbox resume work    # unpause, or boot a stopped --persist box
    runanywhere sandbox stop work      # --persist parks it; otherwise removed
    runanywhere sandbox destroy work   # the only thing that deletes a disk

`resume` needs no new approval — it uses the policy that was already
approved, and nothing can get wider. Clean up when the work is complete:
`stop` for normal sessions, `destroy` only when the human wants a durable
environment removed for good.
