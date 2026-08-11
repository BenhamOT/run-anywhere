# internal/toolchain — runtime requests for sessions

This package maps a runtime request — `python3`, `node`, `go`,
`python+uv` — to the fixed commands and environment that make that
toolchain usable inside a guest. The session layer reads it as
`Spec.Runtime`. Thus an agent can name a language and get a working
interpreter or compiler, and does not need to know how the guest gets
it.

## Surface

- `Lookup(name) (Runtime, error)` — resolves a request. It accepts
  aliases (`python` → `python3`, `js`/`javascript` → `node`, `golang` →
  `go`, `sh` → `bash`, `uv` → `python+uv`, `""` → `none`).
- `Runtime` — the fields are:
  - `Name` — the canonical name.
  - `Setup` — bootstrap commands that are safe to run again. They run
    once, in the provision phase (registry and provisioning egress),
    before any user command.
  - `Env` — `$`-expanded in the guest and applied to each command. It
    keeps toolchain state on the guest's own disk, off the virtio-fs
    mount.
  - `FileExt` + `RunFile(path)` — the one-shot snippet shape that
    `execute_code` uses.
  - `PackageManager` — names the tool that `InstallCommand` runs, for
    approval screens.
- `Runtime.InstallCommand(pkgs)` / `Runtime.ValidatePackages(pkgs)` —
  make the package-manager command for a validated package list. Package
  names must obey a strict alphabet (no whitespace, no quotes, no shell
  metacharacters, no `-` at the start). The code puts each name in single
  quotes in the command. Thus packages that an agent proposes can never
  hide flags or shell syntax.
- `Names()` — the supported set, for error messages.

## Supported runtimes

| Name | Setup | Packages | Notes |
| --- | --- | --- | --- |
| `none` | — | — | the default |
| `python3` | none needed | pip (`--user`, installed with apt on the first package install) | the Ubuntu 24.04 guest contains python3.12, so zero-grant (no-egress) sessions can run Python |
| `python+uv` | uv installer | pip | plus `UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv` for project work with `uv sync` |
| `node` | apt nodejs/npm | npm (`-g` into `$HOME/.runanywhere/npm` with `NPM_CONFIG_PREFIX`; `NODE_PATH`/`PATH` make installs usable) | needs provision-phase egress at provision time |
| `bash` | none needed | — | part of the base image; a zero-grant shell |
| `go` | apt golang-go | — (`go get` is for each module; use exec in a registries session) | `GOPATH`/`GOCACHE` on the guest disk |
| `rust` | apt rustc | — | the one-shot shape compiles to a temporary directory and runs |
| `ruby` | apt ruby-full | gem (`--user-install`) | |

## Invariants

- A runtime choice grants no capability to the code that runs later.
  The `Setup` commands are constants that RunAnywhere wrote. They are
  never agent input. The session policy applies to everything after
  provisioning. This is why `Spec.Runtime` is not in the session approval
  digest.
- A package install DOES grant something: code that the agent chose
  enters the guest over the network. Thus the package list is in the
  digest and on the approval screen (see `internal/session`). The only
  agent input that reaches an install command is the set of validated
  package names.
- Keep `Setup` safe to run again (it must do nothing when the tool
  exists). Then prepared base images for each stack can skip the work
  later, without a format change.
- Keep toolchain state off the shared `/app` mount, with `Env`. Heavy
  small-file IO over Apple's virtio-fs is slow and not reliable.

To add a runtime: add an entry to the `runtimes` map (plus aliases).
Give it an `installer` template and a `PackageManager` name if its
ecosystem has a good ad-hoc package install.
