# internal/plan — manifest → deterministic execution plan

Turns a validated `Manifest` into a `Plan`: exactly what will run, with
what network policy, mounts, and env. No LLM is ever involved on this
path. The plan is also what the pre-flight approval screen renders, so
what the user approves is literally what executes.

## Surface

- `Build(*manifest.Manifest) (*Plan, error)` — the manifest must already
  be validated; `Build` only fails on conditions validation can't see
  (currently: a port that can't be determined from the open URL).
- `Digest(repoDir string, *Plan) string` — sha256 over the canonical JSON
  of `{repo_dir, plan}`, the fingerprint behind out-of-band approval:
  `runanywhere plan` reports it, a human approves the rendered summary in
  the agent's conversation, and `run --approved=<digest>` recomputes it
  and refuses to start on any drift. It binds the resolved repo dir so
  approving one checkout can't authorize another.

`Plan` (and the `manifest.Runtime`/`manifest.Secret`/
`sandbox.NetworkPolicy` types it embeds) carries explicit JSON tags:
`runanywhere plan --json` emits the struct verbatim, so the tag names are
a public API and feed the digest — renaming one invalidates outstanding
approvals and breaks agent consumers.

## The Plan struct

| Field | Meaning |
| --- | --- |
| `ToolchainSteps` | Commands that bootstrap the language toolchain in a fresh guest (e.g. install `uv`). Derived by mapping the manifest's package manager onto a shared runtime request (`internal/toolchain`) — the same one sandbox sessions consume as `Spec.Runtime`. Idempotent, so prebuilt base images can skip them later. |
| `ToolchainEnv` | Env applied to every sandbox command, from the same `toolchain.Runtime`. Used to keep toolchain state (venvs, caches) on the guest's own disk — e.g. `UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv` — because heavy small-file IO on the shared virtio-fs mount is slow and flaky. |
| `InstallSteps` | The manifest's install commands, run with registry network access. |
| `RunCommands` | The manifest's run commands; the last one is the foreground server. |
| `Secrets`, `DataDirs`, `Network` | Passed through from the manifest; `Network.AllowRegistries` starts false — the orchestrator flips it on per install command only. |
| `OpenURL`, `Port` | The browser URL and the guest port parsed from it (explicit port, else 80/443 by scheme). |

## Extending

Support for a new package manager means a new case in `runtimeFor`
mapping it onto an `internal/toolchain` runtime (adding one there if
needed) — only `uv` exists so far. Keep setup steps idempotent and keep
toolchain state off the `/app` mount.
