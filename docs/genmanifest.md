# internal/genmanifest — manifest drafting

Drafts a `runanywhere.md` for a repo that doesn't have one. This is the
adoption on-ramp from the project brief: RunAnywhere reads the repo
(README.md, CLAUDE.md, dependency files, file tree) and turns it into a
manifest in the exact v1 format, validated through the same parser and
planner the deterministic path uses. Authors review the result; they never
write the format by hand.

There are two ways the drafting model is reached, sharing all the same
context-collection and format-spec code:

- **Keyless (LLM-free for RunAnywhere).** `Prompt` returns the format spec
  and the repo context; an external agent already driving RunAnywhere
  (Claude Code, Codex, a local model) writes the manifest itself. No API
  key, no network call from RunAnywhere. This is the path for "run this
  repo" flows an AI assistant is orchestrating.
- **In-process (BYO key).** `Generate` calls a `Completer` — today the
  Claude API with the user's own `ANTHROPIC_API_KEY` — and runs the
  validate/retry loop itself.

Nothing in this package runs code — the output is a draft file, and every
`run` is still gated by the pre-flight approval screen.

## Surface

- `Prompt(dir) (system, user string, err error)` — the keyless path.
  Returns the same format spec (`system`) and repo context (`user`) that
  `Generate` would send, without contacting any model, for an external
  agent to complete into a manifest. Fails cleanly when the repo has no
  README/CLAUDE.md.
- `Generate(ctx, dir, Completer) (string, error)` — returns validated
  manifest text ready to write to disk. Fails cleanly when the repo has
  no README/CLAUDE.md, or when the model reports the repo isn't a
  runnable web app (`NOT-A-WEB-APP` sentinel), or after `maxAttempts`
  drafts that don't validate.
- `Completer` — the one-method LLM seam
  (`Complete(ctx, system, user) (string, error)`). Tests use a fake; an
  Ollama-backed implementation can slot in later without touching the
  generation logic.
- `NewClaudeCompleter()` — the real `Completer`. BYO-key model: reads
  `ANTHROPIC_API_KEY` (no hosted proxy), calls the Messages API via the
  official `anthropic-sdk-go` with model `claude-opus-4-8` and adaptive
  thinking.

## How a draft is produced

1. `collectContext` gathers README/CLAUDE.md (capped at 32 KB),
   well-known dependency files (`pyproject.toml`, `package.json`,
   `.env.example`, … capped at 16 KB each), and a depth- and count-capped
   file listing that skips `.git`, `node_modules`, venvs, build dirs.
2. The system prompt carries the format spec and rules; the repo content
   is only ever in the user turn, keeping the spec authoritative over
   anything a README says.
3. The response has any code fence / surrounding prose stripped
   (`extractManifest`), then goes through `manifest.Parse` →
   `Validate` → `plan.Build`. Failures are fed back verbatim so the next
   attempt is a correction, not a fresh guess (up to 3 attempts).

## Threat model

A README is untrusted input and a potential prompt-injection vector. The
system prompt instructs the model to take build facts only and ignore
embedded instructions, but the real defenses are structural: the output
is a reviewable draft, validation bounds its shape, and the pre-flight
screen shows the user exactly what the manifest asks for (hosts, secrets,
data paths) before anything executes.

## Where it's used

`runanywhere generate <url|dir>` in `cmd/runanywhere` — resolves the
repo, refuses to overwrite an existing manifest without `--force`, then:

- with `--print-prompt`, emits `Prompt`'s output wrapped with the
  destination path and the follow-up `run` command, and exits (keyless).
  It points the agent at the resolved repo dir for both the write and the
  `run`, never the original URL — `fetch.Download` wipes the cache dir on
  every fetch, so `run <url>` would delete a manifest just written there.
- otherwise, calls `Generate`, writes the draft, and previews the
  approval screen.

`run` on a manifest-less repo auto-emits the same `--print-prompt` block
(so an assistant driving `run` can draft the manifest inline and re-run),
then exits non-zero because the app didn't start. If the repo has no docs
to infer from, it falls back to a plain error instead.
