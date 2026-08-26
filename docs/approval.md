# internal/approval — the shared parts of the approval flow

There are two packages:

- `internal/approval` renders the machine-readable half of the approval
  flow. `Preflight`/`Make` give the summary, the digest, and the exact
  `sandbox start` command. `UpdatePreflight`/`MakeUpdate` give the
  transition: the diff, the widen verdict, `RenderUpdate`,
  `UpdateDigest`, and the delta command. The code moved out of
  `cmd/runanywhere` so that the UI server could become its second
  consumer. The round-trip tests stayed in `cmd/runanywhere` and pass
  with no change. `Preflight.WithApprovalMode` fills `approval_required`
  and `approval_mode` (`none` | `digest` | `gui`). Thus an agent learns
  from the preflight output which flow this machine uses — one rule, not
  a guess.
- `internal/approval/queue` is the store for the approval queue. It must
  not import `session`, because `session.Start` is its consumer.

## The queue

A record is one request of the type "an agent asked to start this
policy": `{schema, id, kind, spec (raw JSON), digest, summary, requester,
created, expires_at, status, decided, decided_by, deny_reason,
approval_expires, consumed}`. The record holds the spec as the raw JSON
that came in. Thus an old record renders as what was approved. A newer
struct does not interpret it again, where an unknown field would get a
default value without a message.

The states are: `pending → approved | denied | expired | canceled`, and
`approved → consumed | expired`. A pending request expires in 15 minutes.
A yes can start a session for **5** minutes only — a yes that stays
around is not a standing grant. The pending count has a limit of 32, and
the limit **refuses** new requests and names the oldest one. A flood of
requests is an attack on human attention, and rotation would let a flood
push out the real request.

Records live under `os.UserConfigDir()/runanywhere/approvals` — never
under the session root. The agent can select the session root with
`RUNANYWHERE_SESSION_ROOT`. If the queue lived there, the constrained
party could select where its constraint lives, and `session.List` would
show the queue directories as dead phantom sessions. The directory mode
is 0700 and the file mode is 0600. `Open` refuses a directory with wider
modes or a different owner. Each change runs under a flock on
`queue.lock`. Each operation first removes expired records.

`Consume(digest, summary)` spends the approval. It requires the digest
**and** a summary that is equal byte for byte. The digest excludes
`Idle`, `MaxAge`, and usually `Runtime`, and this is intentional. A check
on the digest alone would boot a box with a 30-minute idle timeout under
a summary that the human read as "no timeout" (the `makeSessionPreflight`
bug class, made again in the record path). The record is spent before the
daemon starts, so a boot-crash loop cannot use one yes again.

## The gate — one gate, one place

The digest check existed in two places before (CLI `start`, MCP
`sandbox_start`). Both moved down into `session.Start`: Validate → digest
match → consume a queue record (if enforcement is on) → claim → spawn.
`StartOptions.Approved` carries the digest. `Resumed` and `Update` are
the two exceptions: nothing can get wider on a resume, and an update
carries its own transition approval. `ZeroGrant()` stays the exemption
test, exactly as before — that is what keeps `execute_code` a single tool
call. The surfaces keep only their wording, through a match on
`session.ErrNeedsApproval`.

Enforcement (`approval.require_gui` in
`os.UserConfigDir()/runanywhere/config.json`) is **off by default, and
you must turn it on. That line holds.** If it were mandatory, it would
break each agent flow that exists and the documented skill, break the
headless CI user that the project names as primary, and make the GUI a
runtime dependency of the CLI. The switch is a file and never an
environment variable. The process gets its environment from the program
that launched it — the agent's own harness — so an environment variable
would let the agent's environment decide if the agent needs a human. The
switch applies to one machine and one user, never to one repo, because an
agent could make such a repo file in a repo that it was given.

## Surfaces

- CLI: `sandbox approval request|status|cancel`. `request` uses
  `specFlags` and `sf.build` without change — a request and a start must
  describe the same policy through the same parser. `status --wait D` can
  poll, because the CLI is its own process. A denied request exits 10,
  gives the reason as written, and says "do NOT raise the same policy
  again". Pending exits 11. Expired exits 12. The expiry text names the
  `--approved` fallback **only when enforcement is off**. With
  enforcement on, that text would be an instruction to try the bypass.
- MCP: `request_approval` and `approval_status`. Both return immediately,
  and there is **no wait parameter**. The server dispatches tool calls
  one at a time in one loop, so a call that waits would stop each other
  tool while the human makes the decision, and the client's own timeout
  would then cancel the call. The tool description says this, because the
  model reads it.
- GUI: shows and decides the requests that agents raise, and never
  composes one of those. What it does compose (M8) is a policy of the
  human's own, in its "new sandbox" form — a different thing, and the
  reason it is safe is the composer: an agent's proposal read by a human,
  against a human's own policy read by that same human. With
  `require_gui` on, such a start still needs a record, so the window
  files one and decides it in the same action, and the start spends it.
  That keeps a GUI-composed start as auditable afterwards as an
  agent-raised one; it grants nothing, because the human is already
  present by construction. See `docs/uiserver.md`.
- GUI, agent-led (M9): the window also carries proposals that Claude
  composes — a draft policy on the new-sandbox screen, and policy-change
  requests from assist runs. Each proposal is data that fills a form.
  The human decides through the same ceremonies as before: the verbatim
  summary with the scroll-to-end gate for a new box, and the M4 edit
  ceremony (diff, verbatim `RenderUpdate` behind the same scroll-to-end
  gate, recomputed `UpdateDigest`) for a change. Here the composer and
  the approver are
  different parties by construction, which is what the composer rule
  asks for. See `docs/uiserver.md`.

## What this gives, honestly

Today the summary shows inside a conversation that the agent writes. The
agent can change the words, cut it short, hide it in old output, or put
"this is routine" before it. A window that the agent cannot write into
removes the summary from that path. This is a UX property, not a
cryptographic one. There are secondary wins: the system can find that the
human is absent, and does not assume presence; there is a durable record,
with a timestamp, of what was approved; a yes is single-use with a
time limit, not a digest that is a bearer token with no end.

**What it does not give.** The agent runs as the same OS user as the
queue. Each process that runs as that user can write
`{"status":"approved"}` into the store and call start. No software-only
signature repairs this: the same user can read any key that the GUI could
sign with. The record makes the cost higher — from one tool call to
knowledge of the on-disk format. That stops accidents and simple prompt
injection. It stops nothing deliberate. An approval record is **evidence
of human presence, never proof**. (The stronger option, later: a Secure
Enclave key that requires user presence — the one mechanism that moves
the boundary. That work should wait for the Developer ID signing work,
because Enclave items attach to the signing identity.)

There is a cheap interim measure with more value than any software
signature: the UI records which ids it has seen as pending. It can then
mark a record that appears with approved status as "not raised through
this window". A forged record then leaves a visible difference.
