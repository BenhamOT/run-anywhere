# internal/genmanifest — manifest drafting

Drafts a `runanywhere.md` for a repo that doesn't have one, keylessly. This
is the adoption on-ramp from the project brief: RunAnywhere reads the repo
(README.md, CLAUDE.md, dependency files, file tree) and, with the exact v1
format spec, hands it to an external AI assistant already driving RunAnywhere
(Claude Code, Codex, a local model) to write the manifest. Authors review the
result; they never write the format by hand.

RunAnywhere makes no LLM call of its own and needs no API key — the assistant
does the drafting. This is the path for "run this repo" flows an AI assistant
is orchestrating.

Nothing in this package runs code, and nothing here writes the manifest — the
assistant does. The draft it writes is validated through the same parser and
planner the deterministic path uses on the next `run`, and every run is still
gated by the pre-flight approval screen.

## Surface

- `Prompt(dir) (system, user string, err error)` — the keyless path.
  Returns the exact v1 format spec (`system`) and the repo context (`user`)
  for an external agent to complete into a manifest, without contacting any
  model. Fails cleanly when the repo has no README/CLAUDE.md to infer from.

## How the prompt is built

1. `collectContext` gathers README/CLAUDE.md (capped at 32 KB),
   well-known dependency files (`pyproject.toml`, `package.json`,
   `.env.example`, … capped at 16 KB each), and a depth- and count-capped
   file listing that skips `.git`, `node_modules`, venvs, build dirs.
2. The system prompt carries the format spec and rules; the repo content
   is only ever in the user turn, keeping the spec authoritative over
   anything a README says.

The assistant's output goes through `manifest.Parse` → `Validate` →
`plan.Build` on the next `run` — the same pipeline the deterministic path
uses — so a draft that wouldn't run is rejected before anything executes.

## Threat model

A README is untrusted input and a potential prompt-injection vector. The
system prompt instructs the drafting agent to take build facts only and
ignore embedded instructions, but the real defenses are structural: the
output is a reviewable draft, validation bounds its shape, and the pre-flight
screen shows the user exactly what the manifest asks for (hosts, secrets,
data paths) before anything executes.

## Where it's used

`runanywhere generate <url|dir>` in `cmd/runanywhere` — resolves the repo,
refuses to overwrite an existing manifest without `--force`, then emits
`Prompt`'s output wrapped with the destination path and the follow-up `run`
command, and exits. It points the agent at the resolved repo dir for both the
write and the `run`, never the original URL — `fetch.Download` wipes the cache
dir on every fetch, so `run <url>` would delete a manifest just written there.

`run` on a manifest-less repo auto-emits the same block (so an assistant
driving `run` can draft the manifest inline and re-run), then exits non-zero
because the app didn't start. If the repo has no docs to infer from, it falls
back to a plain error instead.
