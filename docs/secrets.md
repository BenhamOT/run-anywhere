# internal/secrets — per-app secret storage

Stores app secrets (API keys a session declares by name) in the OS
keychain, scoped per app. Values are only ever injected into the sandbox
as env vars at launch — never written into the repo dir, never shared
across apps.

## Surface

- `Store` interface — `Get(app, name)` (returns `ErrNotFound` when
  absent) and `Set(app, name, value)`.
- `NewStore()` — returns the platform keychain store, or a null store
  that remembers nothing on platforms without an implementation yet (the
  user is then prompted on every run instead of failing).

## Implementations

- **macOS** (`keychain_darwin.go`) — shells out to `/usr/bin/security`
  against the login keychain. The secret value is passed on **stdin**,
  never argv, so it can't appear in the process table. Entries are keyed
  by a service name derived from the app ID plus the secret name.
- **Other platforms** (`store_other.go`) — a null store. `Get` always
  misses, so session resolution falls through to the environment, and
  `Set` fails loudly rather than pretending to persist a value that would
  vanish. This is the path on Linux today, and it is why `--secret NAME`
  still works there: an agent in CI or on a headless box has no keyring
  and supplies secrets by environment anyway. A Secret Service (D-Bus)
  store would only add something on a Linux desktop; it is not built.

## Flow at session start

`session.ResolveSecrets` resolves each secret the spec names: the
per-app keychain entry first, then the calling process's environment
(sessions are agent-driven and never prompt — a missing required value
is an actionable error instead of a hang). The resulting map rides the
daemon's process environment (`RUNANYWHERE_SECRET_<NAME>`, consumed and
unset immediately) into `sandbox.Spec.Env` — memory and sandbox env
only.

## Invariant

Secret values exist only in memory and as sandbox env vars: never on
disk (outside the OS keychain), never in argv, never in the repo dir,
and never in `Spec.ExpandEnv` (which is shell-expanded in the guest).
