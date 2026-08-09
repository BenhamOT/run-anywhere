# internal/approval — the approval flow's shared pieces

Two packages:

- `internal/approval` renders the machine-readable half of the approval
  flow: `Preflight`/`Make` (summary + digest + the exact `sandbox start`
  command) and `UpdatePreflight`/`MakeUpdate` (the transition: diff,
  widening verdict, `RenderUpdate`, `UpdateDigest`, the delta command).
  Hoisted out of `cmd/runanywhere` so the UI server could become its second
  consumer; the round-trip tests stayed in `cmd/runanywhere` and pass
  unchanged. `Preflight.WithApprovalMode` fills `approval_required` /
  `approval_mode` (`none` | `digest` | `gui`) so an agent learns which flow
  this machine uses from preflight output — one rule, not a guess.
- `internal/approval/queue` is the approval queue's store. It must not
  import `session`: `session.Start` is its consumer.

## The queue

A record is one "an agent asked to start this policy" request:
`{schema, id, kind, spec (raw JSON), digest, summary, requester, created,
expires_at, status, decided, decided_by, deny_reason, approval_expires,
consumed}`. The spec is held as the raw JSON that was submitted, so an
older record renders as what was approved rather than being reinterpreted
by a newer struct where an unknown field silently defaults.

States: `pending → approved | denied | expired | canceled`, and
`approved → consumed | expired`. A pending request expires in 15 minutes; a
yes is startable for **5** — a yes that sits around is not a standing
grant. Pending is capped at 32 and the cap **refuses** new requests, naming
the oldest — queue flooding is an attack on human attention, and rotating
would let a flood push the real request out.

Records live under `os.UserConfigDir()/runanywhere/approvals` — never the
session root, which `RUNANYWHERE_SESSION_ROOT` lets the agent choose
(hanging the queue off it would let the constrained party pick where its
constraint lives, and `session.List` would render queue dirs as phantom
dead sessions). Dir 0700, files 0600, and `Open` refuses a dir with wider
modes or a foreign owner. Every mutation runs under a flock on
`queue.lock`; every operation lazily sweeps expired records first.

`Consume(digest, summary)` is the spend: it requires the digest **and** a
byte-equal summary, because the digest deliberately excludes `Idle`,
`MaxAge` and usually `Runtime` — digest equality alone would boot a box
with a 30-minute idle timeout under a summary the human read as "no
timeout" (the `makeSessionPreflight` bug class, recreated in the record
path). The record is spent before the daemon spawns, so a boot-crash loop
cannot replay one yes.

## The gate — one gate, one place

The digest check used to exist twice (CLI `start`, MCP `sandbox_start`);
both moved down into `session.Start`: Validate → digest match → (opt-in)
consume a queue record → claim → spawn. `StartOptions.Approved` carries the
digest; `Resumed` and `Update` are the exemptions (nothing can widen on a
resume; an update carries its own transition approval), and `ZeroGrant()`
is the exemption predicate exactly as it always was — which is what keeps
`execute_code` a single tool call. Surfaces keep only their wording, by
matching `session.ErrNeedsApproval`.

Enforcement (`approval.require_gui` in
`os.UserConfigDir()/runanywhere/config.json`) is **opt-in and default off,
and that line holds**: mandatory-by-default would break every existing
agent flow and the documented skill, break the headless CI user the project
names as primary, and make the GUI a runtime dependency of the CLI. It is a
file and never an environment variable — env is inherited from whatever
launched the process, i.e. the agent's own harness, so an env var would let
the agent's environment decide whether the agent needs a human. Per-machine,
per-user; never per-repo, which an agent could create in a repo it was
handed.

## Surfaces

- CLI: `sandbox approval request|status|cancel`. `request` reuses
  `specFlags` and `sf.build` verbatim — a request and a start must describe
  the same policy through the same parser. `status --wait D` may poll (the
  CLI is its own process); denied exits 10 with the reason verbatim and
  "do NOT raise the same policy again", pending exits 11, expired exits 12
  — and the expiry text mentions the `--approved` fallback **only when
  enforcement is off**, because with it on that would be an instruction to
  attempt the bypass.
- MCP: `request_approval` and `approval_status`, both returning
  immediately, with **no wait parameter at all** — the server dispatches
  tool calls synchronously in one loop, so a blocking wait would stall
  every other tool while the human is mid-decision, and the client's own
  timeout would then cancel the call. The tool description says so, since
  the model reads it.
- GUI: displays and decides, never composes. See `docs/uiserver.md`.

## What this buys, honestly

Today's summary is rendered inside a conversation the agent authors: it can
paraphrase, truncate, bury it in scrollback, or preface it with "this is
routine". A window the agent cannot compose into removes it from that path
— a UX property, not a cryptographic one. Secondary wins: the human's
absence becomes detectable rather than assumed; there is a durable
timestamped record of what was approved; a yes is single-use with a TTL
instead of a digest that is a bearer token valid forever.

**What it does not buy.** The agent runs as the same OS user as the queue.
Any process running as that user can write `{"status":"approved"}` into the
store and call start. No software-only signature fixes this — any key the
GUI could sign with is readable by the same user. The record raises the
cost from one tool call to knowing the on-disk format; that stops accidents
and unsophisticated prompt injection, and it stops nothing deliberate. An
approval record is **evidence of human presence, never proof**. (The
stronger option, later: a Secure Enclave key gated on user presence — the
one mechanism that moves the boundary — which should wait for the Developer
ID signing work, because Enclave items bind to the signing identity.)

As a cheap interim worth more than any software signature, the UI tracks
which ids it has itself seen pending and can flag a record that appears
already-approved as "not raised through this window" — a forgery then
leaves a visible discrepancy.
