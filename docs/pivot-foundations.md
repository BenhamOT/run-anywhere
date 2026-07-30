# Foundations roadmap — capability-scoped agent environments

RunAnywhere is pivoting from *"a code sandbox coding agents send code into"* to
*"an isolated environment an agent runs **inside**, scoped to a job"* — Docker
Desktop for agents. The motivating shape is an email agent that drafts (never
sends) replies, confined so it can reach the Gmail API and nothing else on the
operator's machine or network.

Two decisions frame everything here:
- **Bring-your-own-agent.** RunAnywhere stays keyless and makes no LLM call. It
  provides the isolated VM + scoped capabilities; the operator's own agent runs
  inside the box and does its own reasoning.
- **Additive.** `execute_code` and the coding-agent sandbox are unchanged.
  Capability-scoped environments are a new surface on the same
  session/spec/approval/backend foundation.

**Already shipped (the thin vertical slice, 2026-07-27):** `internal/capability`
(named capabilities → scoped egress + secret names), `Spec.Capabilities` folded
into the enforced policy via `EffectiveHosts`/`EffectiveSecretNames` and into
the approval summary + digest, the `--capability` / `capabilities` CLI and MCP
surfaces, and `examples/email-agent` as the bring-your-own-agent proof. That
slice runs on today's weaker guarantees. This document is the deeper work that
makes it production-grade.

## Invariants every item must preserve

- `sandbox.Spec` is derived entirely from the human-approved session spec;
  backends never widen it.
- No exec or install can widen the policy after approval.
- Secret values live only in memory and as guest env vars — never on disk, in
  argv, in the repo dir, or in MCP traffic (names only).
- `execute_code` only ever runs in a zero-grant session.
- A capability is a grant: it stays in `ZeroGrant`, the digest (by name **and**
  expansion), and the approval summary; its only path to enforcement is
  `EffectiveHosts` / `EffectiveSecretNames`, never a capability-specific
  backend hole.
- Durable guest state is bound to the digest that created it: only the approved
  policy can re-attach to an environment's disk, so state never crosses from
  one approval to another.

Ordered by how much each unblocks the end state — *an email agent that can only
reach Gmail, safely, for weeks*.

---

## B1. Real per-API egress scoping *(highest leverage — the security thesis)*

**Today.** `internal/sandbox/vz/firewall.go` resolves each allowed hostname to
IPv4 **once at apply time** and pins the addresses as static nftables rules. So
a long-lived, single-API agent breaks when a rotating CDN/anycast IP for
Gmail/Anthropic goes stale.

*Done (2026-07-27):* the scoped registry lane. `AllowRegistries` no longer
switches the firewall off — it expands to the runtime's registry hosts
(`internal/egress/registry`), the lockdown is keyed on `Command.Phase` so it
fires in every session, and `internal/egress` is the shared policy language.
A session can now install a pip package and still be denied everything else.
Two pieces of this item remain open, below.

**Build.**
- **Refreshing allowlist:** nftables *named sets* repopulated by a periodic
  in-guest re-resolver (or a userspace SNI/DNS-aware egress proxy) so rotating
  IPs stay reachable without a session restart. Dual-stack (IPv6 — today is
  IPv4-only via `getent ahostsv4` / `ip daddr`). This is also what makes the
  wildcard patterns `internal/egress` already parses enforceable — today both
  `Spec.Validate` and the vz renderer refuse them.
- **Firewall the provision phase.** `EgressFor(PhaseProvision)` and
  `NetworkPolicy.ProvisionHosts` compute the right scoped allowlist, but the vz
  backend only applies a ruleset on the first `PhaseRun` command — so toolchain
  setup and boot-time installs still run with unrestricted egress, and a
  packages-only spec renders "Network none — all egress denied" while `pip
  install` runs arbitrary setup code with the whole internet reachable. Close
  the DNS-to-gateway covert channel noted in `firewall.go` at the same time.
- Consider host:port / SNI granularity instead of IP-granular `ip daddr accept`
  (which over-approves co-hosted domains and all ports).

**Done when.** A session scoped to `gmail.googleapis.com` stays connected across
an IP rotation; a session can install a pip package and still be denied egress
to any non-registry, non-capability host; `selftest` gains cases for
rotation-survival and registry-scoping.

## B2. Persistence & long-lived environments ✅ *(2026-07-28, minus snapshots)*

**Was.** Sessions were ephemeral by construction: `daemon.shutdown` /
`inst.Close` deleted the instance dir (`disk.img`, `seed.iso`,
`efistore.nvram`) and the session dir. Only a mounted host repo dir survived;
`--idle 0` kept a box alive but a clean stop or crash discarded it. There was no
re-attach path — `Create` always built fresh.

**Built.**
- **Persistence is a grant.** `Spec.Persist` (`--persist`, MCP `persist`) rides
  the approval summary and the digest, and makes a spec non-zero-grant — so
  `execute_code` can never acquire a durable box. The approval screen gained a
  `Storage` line, and the lines persistence would otherwise falsify (the
  "removed with the session" workspace, the idle timer) now say what actually
  happens.
- **The disk is bound to its approval digest.** `State.Digest` records what an
  environment was created under and `session.claim` refuses a start whose spec
  digests differently, naming `sandbox resume` / `sandbox destroy`. This is the
  invariant that keeps state written under a wide grant from being handed to a
  session approved under a narrow one; dropping `--persist` is itself a
  mismatch, so a durable env is never silently reaped.
- **Non-destructive stop + re-attach.** `sandbox.Spec.StateDir` expresses
  persistence to a backend as a caller-owned *location*, never a policy: set,
  `Create` re-attaches to the instance already there and `Close` leaves it
  behind. The session layer points it at `<session dir>/vm`. Stop parks the
  environment (`StatusStopped`, disk kept), `Resume` unpauses or re-boots it
  with the spec it already recorded — no new approval, since nothing can widen
  — and `Destroy` is the only thing that deletes it. `State.Provisioned` lets a
  resume skip runtime setup and boot installs entirely.
- **Pause / resume** on `sandbox.Instance`, the daemon protocol, the CLI and
  MCP. Both are taken under the exec queue so a command in flight finishes first, and
  an exec against a paused session gets an actionable error rather than
  blocking on stopped vCPUs.
- **`MaxAge` kept and re-read**: persistence does not relax it — the cap still
  stops the box, it just no longer destroys it, and it stays on the approval
  screen.
- Re-attach details worth not re-deriving: the guest's cloud-init identity
  (hostname, instance-id, mount set) and its SSH private key persist beside the
  disk, because cloud-init bakes `authorized_keys` and `/etc/fstab` into the
  disk on first boot and never revisits them. **Hostname and MAC persist
  together** — a stable hostname with a fresh MAC matches the previous boot's
  dead lease through `lookupLeaseIP`'s hostname fallback. See
  [sandbox-vz](sandbox-vz.md).

**Still open.**
- **Snapshots** (`SaveMachineStateToPath` / `RestoreMachineStateFromURL`) are
  not built. A persistent instance logs Apple's own
  `ValidateSaveRestoreSupport` answer at boot, and the expectation that a
  virtio-fs share would disqualify us **was wrong**: on macOS 15.6 / arm64 it
  answers *yes* with `/app` attached. So this is an open opportunity — a paused
  box could checkpoint to a file and restore without a boot at all — rather
  than a blocked path. Cheap disk checkpoints via the existing APFS `clonefile`
  are still available too.
- Resource caps on a durable box (B4) matter more now that one can sit on the
  machine for weeks.

**Done when.** ✅ A named environment can be stopped and re-attached with its
guest state intact, and paused/resumed without a full reboot. `selftest` proves
both against a real VM: a marker written to the guest's own disk (not the `/app`
host mount) survives a stop and re-attach, and pause/resume leaves the box
usable.

## B3. Capability system maturation

**Today.** The registry is Go code; a capability contributes hosts + secret
names only; scopes (e.g. "never sends") are declared and approved but **kept by
the connector, not enforced**. `Spec.Runtime` is scalar — one runtime per
session.

**Build.**
- **Scope enforcement, not just declaration:** once B1 gives path/SNI
  granularity, enforce verbs at the egress layer (e.g. deny the Gmail *send*
  endpoint for a draft-only capability).
- **Data-driven, versioned registry:** move capabilities to an embedded
  manifest with a version per capability, so a definition change is a visible,
  re-approval-forcing event rather than a code edit.
- **Connector provisioning:** a capability that needs a pre-baked tool composes
  with runtime `Setup` (needs multi-runtime support) or base-image baking
  (`internal/sandbox/vz/image.go`, currently stock Ubuntu).
- **Capability-scoped secret identity:** a stable keychain `AppID` for a
  long-lived capability, instead of overloading the session name.
- **More flagship capabilities:** `email-graph` (Outlook), `calendar`,
  `browser` (headless, via a forwarded port), `slack`, `mcp-connector`.

**Done when.** A draft-only email capability is provably unable to send;
capabilities carry versions that gate re-approval.

## B4. Control plane — the "Docker Desktop" surface

**Today.** `sandbox list` reports name/liveness/uptime/forwards, plus a durable
environment's footprint; pause/resume/destroy verbs and the approval digest in
`state.json` landed with B2. There is still no inspect, the capability policy
is not stored or shown, and `sandbox.Spec` / `session.Spec` have no
CPU/memory/disk fields (hardcoded in `vz_darwin.go`). Addressing is by mutable
session name.

**Build.**
- Richer list/inspect: surface each environment's capability policy (persist
  the rendered summary in `state.json` next to the digest B2 already records).
- Stable environment IDs / labels; a per-environment activity/egress audit view
  (the MCP server already logs every tool call — promote that to a durable
  per-env trail).
- Resource caps: add CPU/memory/disk to both specs (and to the digest if
  policy-relevant) and thread them into `vmConfig`.
- North-star: a desktop GUI over the same CLI/MCP surface — the human's approval
  + management pane. The headless, agent-driven path stays primary.

**Done when.** An operator can list running agent boxes with their exact
capability policy, inspect what each has done, cap their resources, and
pause/resume/destroy them.

## B5. Reach *(parallelizable)*

**Today.** The only backend is macOS/Virtualization.framework; `internal/secrets`
is a darwin keychain impl + a null stub elsewhere.

**Build.** A Linux backend + Linux secret store (the operator's agent is often
on Linux or in CI), then Windows — which carries the "installs nothing" thesis
and deserves an early throwaway spike (Hyper-V is absent on Home edition; WSL2
costs a reboot).

**Done when.** `go test ./...` + a backend `selftest` pass on Linux with real
secret storage; a Windows isolation path is validated or explicitly ruled out.

---

## Sequencing & risks

- **B1 is the crux and the hardest piece.** The slice ships on today's weaker
  egress guarantee, so B1 should follow quickly rather than sit at the end — the
  whole "safe agent in a box" pitch rests on it. B2 raised the stakes twice
  over: a durable box lives long enough for a pinned CDN address to rotate out
  from under it, and every resume re-enters the still-unfirewalled provision
  phase.
- **Scope enforcement lags B1.** Until the egress layer can enforce verbs,
  "never sends" is a connector promise; the approval screen must not overclaim.
- **The isolation primitive is commoditising** (Apple `container`,
  microsandbox) — keep `internal/sandbox/vz` behind the `sandbox.Backend` seam
  so B2/B5 can swap it if maintaining our own boot path stops paying off.
