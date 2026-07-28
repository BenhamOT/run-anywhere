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
  extra `$`-expanded env, idle timeout, and an optional hard lifetime cap
  (`MaxAgeSeconds`). `EffectiveHosts()` / `EffectiveSecretNames()` fold each
  capability's expansion into the enforced egress allowlist and injected
  secrets, so a capability's hosts are genuinely what the firewall confines to.
  `Validate()` canonicalises `AllowHosts` and `Capabilities` **in place** (see
  [egress](egress.md)), so a re-spelling is never mistaken for a policy change;
  it also rejects wildcard hosts, which no backend can enforce yet.
- `Spec.Digest()` — sha256 over the approval-relevant fields (everything
  except name, timeouts, and runtime — those grant no capability;
  packages AND capabilities ARE covered, capabilities by name and by their
  expanded hosts/secrets so editing what a capability grants forces
  re-approval): `sandbox preflight` reports it, the human approves the
  rendered summary, `sandbox start --approved=<digest>` refuses on mismatch.
- `Spec.ZeroGrant()` — true when the spec asks for nothing a human
  could meaningfully approve: no repo dir, no egress, no registries, no
  packages, no secrets, no capabilities, no forwarded ports. Zero-grant sessions start
  **without the digest ceremony** (CLI and MCP alike); anything above
  zero-grant keeps it in full. This is what makes the code-interpreter
  shape (`execute_code` over MCP) a single tool call.
- `Spec.Render()` — the human approval summary; the single source of
  what a human sees before granting a session its policy.

## Anatomy

```
<root>/<name>/            root = UserCacheDir/runanywhere/sessions,
  state.json              overridable via RUNANYWHERE_SESSION_ROOT
  daemon.sock             (keep it short: unix socket paths cap ~104 bytes)
  session.log
  workspace/              only for repo-less sessions: the dir at /app
```

`Start` (launch.go) claims the name (reaping a stale dir whose pid is
dead), writes `state.json`, and spawns the same binary as a detached
process — hidden `sandbox-daemon` command — with stdout/stderr pointed
at `session.log`, then polls state + socket until ready, streaming boot
progress. `RunDaemon` (daemon.go) creates the workspace if needed,
boots the VM, provisions the spec's runtime (fixed, RunAnywhere-authored
setup commands run in `sandbox.PhaseProvision`), installs the spec's
approved packages the same way (a command built by `internal/toolchain`
from the digest-covered list — the session's own policy, including a
zero-grant deny-all, applies to everything after), forwards ports, then
serves a JSON-lines protocol on the unix socket: one request per
connection (`ping`, `exec`, `install`, `stop`, `write_file`,
`read_file`, `list_files`), exec output streamed back as base64 frames
ending in a `done` frame with the exit code. The `install` op runs the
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

## Lifecycle

- **Idle timeout** — no client activity for `Idle()` (default 30 min)
  and the daemon tears the VM down and removes the session dir.
- **Max age** — `MaxAge()` > 0 caps total lifetime regardless of
  activity (default: none) — the ceiling on "agents can spin up VMs
  freely".
- **Clean stop** — `stop` op; daemon closes the instance and removes its
  dir entirely. Nothing survives a cleanly stopped session (sessions
  have no data mounts; the repo dir — or the scratch workspace, deleted
  with the session dir — is the only shared state).
- **Crash** — the state dir remains with a dead pid; `List` reports it
  `dead`, `Stop` reaps it, and `Start` on the same name reclaims it.
- **Client disconnect mid-exec** — the daemon cancels the exec (the
  guest command is killed) rather than wedging the session.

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
- Secret **values** exist only in memory and in the daemon's process
  environment at spawn (`RUNANYWHERE_SECRET_<NAME>`, consumed and unset
  immediately) — never in `state.json`, argv, or the log. Only names are
  recorded.
- File ops never reach outside the workspace mount (see above); they
  are the only host-side file access the daemon performs for clients.
- One exec at a time per session (`execMu`): keeps output coherent and
  the vz backend's install→run firewall transition unraced.
- `state.json` writes are atomic (tmp + rename) so polling clients never
  see partial state.

Tests drive `RunDaemon` in-process against `sandboxtest` over a real
unix socket — no VM, no fork.
