# internal/session — persistent sandbox sessions

One VM held by a background daemon across CLI invocations, so an agent
can boot once and exec repeatedly (build, test, read the failure, retry)
instead of paying a VM boot per command. This is the engine behind
`runanywhere sandbox …` and the MCP server; both are thin clients of it.

## Model

A session is a **fixed, user-approved policy** (`Spec`) plus a daemon
process owning one `sandbox.Instance`:

- `Spec` — name, repo dir (mounted read-write at `/app`), egress
  allowlist, whether package registries are reachable
  (`AllowRegistries`, session-wide — the install/run phase split doesn't
  exist in an interactive session, so registry access is a declared,
  approved property instead), forwarded guest ports, secret *names*,
  extra `$`-expanded env, idle timeout.
- `Spec.Digest()` — sha256 over the approval-relevant fields (everything
  except name and idle timeout), mirroring `plan.Digest`: `sandbox
  preflight` reports it, the human approves the rendered summary,
  `sandbox start --approved=<digest>` refuses on mismatch.
- `Spec.Render()` — the human approval summary; the session counterpart
  of `preflight.Render` and the single source of what a human sees.

## Anatomy

```
<root>/<name>/            root = UserCacheDir/runanywhere/sessions,
  state.json              overridable via RUNANYWHERE_SESSION_ROOT
  daemon.sock             (keep it short: unix socket paths cap ~104 bytes)
  session.log
```

`Start` (launch.go) claims the name (reaping a stale dir whose pid is
dead), writes `state.json`, and spawns the same binary as a detached
process — hidden `sandbox-daemon` command — with stdout/stderr pointed
at `session.log`, then polls state + socket until ready, streaming boot
progress. `RunDaemon` (daemon.go) boots the VM, forwards ports, then
serves a JSON-lines protocol on the unix socket: one request per
connection (`ping`, `exec`, `stop`), exec output streamed back as
base64 frames ending in a `done` frame with the exit code. Clients
(client.go) are used by both `cmd/runanywhere` and `internal/mcpserver`.

## Lifecycle

- **Idle timeout** — no client activity for `Idle()` (default 30 min)
  and the daemon tears the VM down and removes the session dir.
- **Clean stop** — `stop` op; daemon closes the instance and removes its
  dir entirely. Nothing survives a cleanly stopped session (sessions
  have no data mounts; the repo dir itself is the shared state).
- **Crash** — the state dir remains with a dead pid; `List` reports it
  `dead`, `Stop` reaps it, and `Start` on the same name reclaims it.
- **Client disconnect mid-exec** — the daemon cancels the exec (the
  guest command is killed) rather than wedging the session.

## Invariants

- An `exec` can never widen the policy: every exec runs with the spec's
  `AllowRegistries` and the instance's allowlist, decided at approval
  time. There is no per-exec network escape hatch, by design.
- Secret **values** exist only in memory and in the daemon's process
  environment at spawn (`RUNANYWHERE_SECRET_<NAME>`, consumed and unset
  immediately) — never in `state.json`, argv, or the log. Only names are
  recorded.
- One exec at a time per session (`execMu`): keeps output coherent and
  the vz backend's install→run firewall transition unraced.
- `state.json` writes are atomic (tmp + rename) so polling clients never
  see partial state.

Tests drive `RunDaemon` in-process against `sandboxtest` over a real
unix socket — no VM, no fork.
