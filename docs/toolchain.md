# internal/toolchain — runtime requests, shared by plan and sessions

Maps a runtime request — `python3`, `node`, `python+uv` — to the
deterministic commands and environment that make that toolchain usable
inside a guest. `plan.Build` derives the request from a manifest's
runtime entry; the session layer takes it directly as `Spec.Runtime`.
Both consume the same `Runtime` value, so a toolchain behaves
identically under `runanywhere run` and in a sandbox session.

## Surface

- `Lookup(name) (Runtime, error)` — resolves a request, accepting
  aliases (`python` → `python3`, `uv` → `python+uv`, `""` → `none`).
- `Runtime` — `Name` (canonical), `Setup` (idempotent bootstrap
  commands, run once with install-phase/registry egress before any user
  command), `Env` (`$`-expanded in the guest, applied to every command —
  keeps toolchain state on the guest's own disk, off the virtio-fs
  mount), `FileExt` + `RunFile(path)` (the one-shot snippet shape
  `execute_code` uses).
- `Names()` — the supported set, for error messages.

## Supported runtimes

| Name | Setup | Notes |
| --- | --- | --- |
| `none` | — | the default |
| `python3` | none needed | the Ubuntu 24.04 guest ships python3.12, so zero-grant (no-egress) sessions can still run Python |
| `python+uv` | uv installer | plus `UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv`; what manifests with `managed with uv` compile to |
| `node` | apt nodejs/npm | needs install-phase egress at provisioning time |

## Invariants

- Picking a runtime grants no capability to the code that later runs:
  `Setup` commands are RunAnywhere-authored constants, never
  agent-supplied, and the session/plan policy applies to everything
  after provisioning. That is why `Spec.Runtime` is excluded from the
  session approval digest.
- Keep `Setup` idempotent (no-ops when the tool exists) so prebuilt
  per-stack base images can skip the work later without a format
  change.
- Keep toolchain state off the shared `/app` mount via `Env` — heavy
  small-file IO over Apple's virtio-fs is slow and flaky.

Extending: a new runtime is a new entry in the `runtimes` map (plus
aliases). If a manifest package manager should map to it, add the case
in `plan.runtimeFor`.
