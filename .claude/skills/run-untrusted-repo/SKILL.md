---
name: run-untrusted-repo
description: >
  Run, build, or test a repo you have not audited — "clone and run this",
  "does this repo work", "try this GitHub project", "run
  https://github.com/owner/repo". Uses RunAnywhere to execute it in a local
  VM sandbox with deny-by-default network egress instead of on the host.
  Use whenever the code's provenance is someone else's repo, even if it
  looks harmless.
---

# Run an untrusted repo in a sandbox

Never `pip install`, `npm install`, or execute an unaudited repo directly
on the host. The sandbox is the default, not the fallback: RunAnywhere
boots a local VM, mounts only the repo, denies all egress except what a
human approved, and keeps secrets out of the environment you run in.

Requires the `runanywhere` binary (https://github.com/BenhamOT/run-anywhere).

## Quick, no-grant work (scripts, snippets, scratch code)

A session that asks for nothing — no repo dir, no network, no
registries, no packages, no secrets, no capabilities, no ports, and
nothing kept after it stops — is zero-grant and needs no approval:

    runanywhere sandbox start --name scratch --runtime python3
    runanywhere sandbox exec scratch -- python3 /app/script.py

Runtimes: python3, python+uv, node, go, rust, ruby, bash. Over MCP the
same shape is one `execute_code` call.

## Run or iterate on a repo

1. `runanywhere sandbox preflight <dir or github-url> [flags] --json` —
   nothing boots; it returns `summary`, `digest`, `zero_grant`, and a
   ready-to-run `start_command`. A GitHub URL is fetched to a local
   cache dir (no git) and the resolved dir is what approval binds to.
   Flags to declare what the work needs:
   - `--registries` — adds the runtime's package registries to the
     allowlist for the whole session, so installs work at any time. The
     firewall stays deny-by-default; the summary prints the exact hosts
   - `--pkg NAME` (repeatable) — propose dependencies; they install at
     boot via the runtime's package manager and ride the digest
   - `--capability NAME` (repeatable) — a named agent capability, e.g.
     `email-gmail` or `llm-anthropic`, granting a scoped egress
     allowlist plus the secrets its connector reads. For an agent that
     runs *inside* the box. Rides the digest by name and by expansion
   - `--persist` — keep the environment's disk when it stops, so
     `sandbox resume` re-attaches to the same box with everything it
     installed. For a long-lived agent environment, not for one-off
     repo work: it leaves a durable VM on the human's machine until
     `sandbox destroy`, so it rides the digest, and the disk is bound
     to that digest — a different policy cannot re-attach to it
   - `--runtime python3|node|go|…`, `--allow host1,host2`,
     `--forward 8000`, `--secret NAME`, `--setenv K=V` (never secret
     values — use `--secret`)
2. Show `summary` to the human **verbatim** and ask for approval. Do not
   paraphrase away packages, secrets, capabilities, or network entries;
   the summary is the security boundary. A capability expands to hosts
   and secret names on the screen — show that expansion, not just the
   capability's name.
3. Only after an explicit yes, run the returned `start_command` (it
   carries `--approved=<digest>`). A digest mismatch means the policy
   changed since review: re-preflight, re-ask.
4. Iterate: `runanywhere sandbox exec work -- <command>` for each step —
   output and exit code come back; each exec is a fresh shell in `/app`.
   The words after `--` are one command's argv, so quoting is preserved
   and nothing is re-split: write `-- python3 -c 'print(40+2)'` and it
   arrives intact. Shell syntax — pipes, `&&`, redirects, globs — means
   asking for a shell: `-- sh -c 'cd /app && pytest -q | tail -5'`.
   `runanywhere sandbox logs work` for the transcript;
   `runanywhere sandbox install work <pkg…>` for additional packages
   (allowed only when the session was approved with `--registries`).
5. `runanywhere sandbox stop work` when done. A `--persist` environment
   is parked rather than removed — `sandbox resume work` brings it back
   with no new approval (the policy is the one already approved), and
   `sandbox destroy work` is what actually deletes its disk.

## Anything that keeps running is a process, not an exec

An exec runs a command and waits for it to end. For a dev server, a
worker, or anything else meant to stay up, do **not** wrap it in
`nohup … &` inside an exec — use a managed process:

    runanywhere sandbox process start work web --ready-port 8000 -- npm run dev
    curl http://127.0.0.1:8000/          # via --forward
    runanywhere sandbox process logs work web
    runanywhere sandbox process list work
    runanywhere sandbox process stop work web

It gets a name, its own log inside the guest, a status the guest is
actually asked for, and an off switch; it stays out of the session's
command queue, so execs still work while it runs, and the session will
not idle out while it is up. `process start` returns once the process
has proved it stayed up — if it died immediately you get its log back
instead of a false success. Over MCP these are `start_process`,
`stop_process`, `list_processes` and `process_logs`.

This grants nothing new: a process runs the commands an exec could
already run, under the policy the human approved, so it needs no new
preflight. The one flag to ask a human about first is `--autostart`
(`autostart: true`), which runs that command again on **every boot** of a
`--persist` environment, unattended.

Restarting a process by name (no command) keeps what it was recorded
with — command, ready port and autostart. Leave `autostart` out when you
restart one: sending `false` switches off a setting the human agreed to.

Never answer an approval prompt yourself, never pipe `y`, and never
invent a digest. If the human declines, stop.

The session policy is fixed at approval time; if you need more network
access, packages in a no-registries session, or new secrets or
capabilities later, that is a new preflight and a new human approval.
