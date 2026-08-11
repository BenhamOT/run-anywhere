# internal/secrets — secret storage for each app

This package stores app secrets (API keys that a session declares by
name) in the OS keychain. Each app has its own scope. The session injects
the values into the sandbox as environment variables at launch only. The
values never go into the repo directory, and apps never share them.

## Surface

- `Store` interface — `Get(app, name)` (returns `ErrNotFound` when the
  entry is absent) and `Set(app, name, value)`.
- `NewStore()` — returns the keychain store for the platform. On a
  platform without an implementation, it returns a null store that keeps
  nothing. The user then gets a prompt on each run, and the program does
  not fail.

## Implementations

- **macOS** (`keychain_darwin.go`) — runs `/usr/bin/security` against the
  login keychain. The secret value goes to the program on **stdin**,
  never in argv, so the value cannot show in the process table. The key
  for each entry is a service name made from the app ID plus the secret
  name.
- **Other platforms** (`store_other.go`) — a null store. `Get` always
  misses, so session resolution falls through to the environment. `Set`
  fails with a clear error. It does not pretend to keep a value that
  would be lost. This is the path on Linux today, and it is why
  `--secret NAME` operates there: an agent in CI or on a headless machine
  has no keyring and supplies secrets through the environment. A Secret
  Service (D-Bus) store would help only on a Linux desktop. It is not
  built.

## Flow at session start

`session.ResolveSecrets` resolves each secret that the spec names. It
looks in the keychain entry for the app first, then in the environment of
the calling process. Sessions are agent-driven and never prompt: a
missing required value is a clear error, not a hang. The result map goes
to the daemon in its process environment (`RUNANYWHERE_SECRET_<NAME>`,
which the daemon reads and then removes) and then into
`sandbox.Spec.Env`. The values stay in memory and in the sandbox
environment only.

## Invariant

Secret values exist only in memory and as sandbox environment variables.
They never go on disk (except in the OS keychain), never in argv, never
in the repo directory, and never in `Spec.ExpandEnv` (the guest shell
expands that field).
