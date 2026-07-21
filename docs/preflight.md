# internal/preflight — the approval screen

Renders the human-readable summary shown before anything runs. This is
the primary defense against malicious manifests, and it doubles as cost
transparency (the user's own API key is what gets spent).

## Surface

- `Render(*plan.Plan) string` — the full approval text.

## What it shows

In plain language, everything the app gets:

- the runtime (as written in the manifest),
- each secret with required/optional and its description,
- the runtime network allowlist (or "none at runtime"), with the note
  that package registries are reachable during install,
- the persisted data dirs (or "nothing persisted"),
- every command that will run in the sandbox, labeled
  `prepare` / `install` / `run`,
- the closing guarantee: "Nothing outside the sandbox and the data
  folder above is touched."

## Invariant

The screen is rendered from the `Plan` — the same object the
orchestrator executes — never from the raw manifest. Whatever the user
approves is what runs; if a new capability is added to `Plan`, it must
also be surfaced here.

`runanywhere validate` and `runanywhere generate` reuse `Render` to
preview the screen without booting anything; `run` shows it and asks for
confirmation (skippable with `--yes` for scripting).
