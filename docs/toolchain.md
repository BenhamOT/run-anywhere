# internal/toolchain — runtime requests for sessions

Maps a runtime request — `python3`, `node`, `go`, `python+uv` — to the
deterministic commands and environment that make that toolchain usable
inside a guest. The session layer consumes it as `Spec.Runtime`, so an
agent can name a language and get a working interpreter or compiler
without knowing how the guest provisions it.

## Surface

- `Lookup(name) (Runtime, error)` — resolves a request, accepting
  aliases (`python` → `python3`, `js`/`javascript` → `node`, `golang` →
  `go`, `sh` → `bash`, `uv` → `python+uv`, `""` → `none`).
- `Runtime` — `Name` (canonical), `Setup` (idempotent bootstrap
  commands, run once in the provision phase (registry + provisioning egress) before any user
  command), `Env` (`$`-expanded in the guest, applied to every command —
  keeps toolchain state on the guest's own disk, off the virtio-fs
  mount), `FileExt` + `RunFile(path)` (the one-shot snippet shape
  `execute_code` uses), and `PackageManager` (naming what
  `InstallCommand` invokes, for approval screens).
- `Runtime.InstallCommand(pkgs)` / `Runtime.ValidatePackages(pkgs)` —
  build the package-manager invocation for a validated package list.
  Names are held to a strict alphabet (no whitespace, quotes, shell
  metacharacters, or leading `-`) and single-quoted into the command,
  so agent-proposed packages can never smuggle flags or shell syntax.
- `Names()` — the supported set, for error messages.

## Supported runtimes

| Name | Setup | Packages | Notes |
| --- | --- | --- | --- |
| `none` | — | — | the default |
| `python3` | none needed | pip (`--user`, bootstrapped via apt on first install) | the Ubuntu 24.04 guest ships python3.12, so zero-grant (no-egress) sessions can still run Python |
| `python+uv` | uv installer | pip | plus `UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv` for project work via `uv sync` |
| `node` | apt nodejs/npm | npm (`-g` into `$HOME/.runanywhere/npm` via `NPM_CONFIG_PREFIX`; `NODE_PATH`/`PATH` make installs usable) | needs provision-phase egress at provisioning time |
| `bash` | none needed | — | ships with the base image; zero-grant shell |
| `go` | apt golang-go | — (`go get` is per-module; use exec in a registries session) | `GOPATH`/`GOCACHE` on the guest disk |
| `rust` | apt rustc | — | one-shot shape compiles to a tmpdir and runs |
| `ruby` | apt ruby-full | gem (`--user-install`) | |

## Invariants

- Picking a runtime grants no capability to the code that later runs:
  `Setup` commands are RunAnywhere-authored constants, never
  agent-supplied, and the session policy applies to everything after
  provisioning. That is why `Spec.Runtime` is excluded from the
  session approval digest.
- Package installs DO grant something — agent-chosen code enters the
  guest over the network — so the package list is digest-covered and
  shown at approval (see `internal/session`). The only agent input that
  reaches an install command is the validated package names.
- Keep `Setup` idempotent (no-ops when the tool exists) so prebuilt
  per-stack base images can skip the work later without a format
  change.
- Keep toolchain state off the shared `/app` mount via `Env` — heavy
  small-file IO over Apple's virtio-fs is slow and flaky.

Extending: a new runtime is a new entry in the `runtimes` map (plus
aliases); give it an `installer` template and a `PackageManager` name
if its ecosystem has a sensible ad-hoc package install.
