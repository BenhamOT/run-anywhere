# internal/manifest — the runanywhere.md parser

Parses `runanywhere.md` files: structured markdown that describes how to
install, run, and sandbox an app. The format is deliberately constrained
so the deterministic path never needs an LLM, while staying
prose-friendly enough for authors to write by hand.

## Surface

- `Filename` — `"runanywhere.md"`, the file looked for at a repo root.
- `Load(dir)` / `ParseFile(path)` / `Parse(io.Reader)` — produce a
  `*Manifest`.
- `Manifest.Validate() error` — returns a `*ValidationError` aggregating
  every problem at once (so authors fix a manifest in one pass), or nil.

## The Manifest struct

| Field | Source in the file |
| --- | --- |
| `Name` | H1 heading |
| `Description` | Prose between the H1 and the first `##` |
| `Runtime` | `- runtime:` bullet, parsed into `{Raw, Language, Version, Manager}` (e.g. `python 3.12, managed with uv`) |
| `Install` | `- install:` bullet(s), run in order |
| `Secrets` | `- secrets:` bullets: `NAME (required|optional) — description` |
| `Network` | `- network:` — runtime egress allowlist of bare hostnames |
| `Data` | `- data:` — repo-relative paths persisted across restarts |
| `Run` | Lines of the `## Run` section; the last stays in the foreground |
| `OpenURL` | `open:` line in `## Run` |

## Parsing behavior worth knowing

- **Forward compatible**: unknown sections and unknown requirement keys
  are ignored, so v2 additions don't break v1 parsers.
- Code fences around a copy-pasted manifest are tolerated.
- Trailing `# comment`s are stripped (only when the `#` starts the value
  or follows whitespace, so URLs containing `#` survive).
- Indented lines continue the previous entry (wrapped descriptions).

## Validation rules

Name, runtime, a run command, and an absolute `open:` URL are required
(v1 targets web apps). Secret names must be valid env-var names; data
paths must stay inside the repo; network entries must be bare hostnames.

The canonical fixture is `testdata/reference.md` — the manifest of the
reference FastAPI app that defines v1 acceptance.
