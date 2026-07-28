# internal/capability — named agent capabilities

A capability is a **named bundle of grants** an agent running *inside* a box
can be given: a scoped egress allowlist plus the secret names its connector
reads. `email-gmail` means "reach the Gmail API, read `GMAIL_OAUTH_TOKEN`, and
(by contract) draft but never send"; `llm-anthropic` means "reach
`api.anthropic.com`, read `ANTHROPIC_API_KEY`".

This is the surface behind RunAnywhere's pivot from "a code sandbox coding
agents send code into" to "an isolated environment an agent runs *in*, scoped
to a job" (Docker Desktop for agents). RunAnywhere stays keyless and makes no
LLM call — the agent does its own reasoning inside the box; a capability just
declares, legibly and approvably, what that box can touch.

## Model

The package is a data registry with validators and **no side effects**, the
same shape as `internal/toolchain`. It never reaches a backend directly.

```go
type Capability struct {
    Name        string   // "email-gmail" — on the session-name alphabet
    Summary     string   // one line for the approval screen
    Scopes      []string // human verbs: "draft replies — never sends"
    Hosts       []string // egress allowlist this capability adds
    SecretNames []string // secrets the connector reads
    Setup       string   // pointer to setup docs (optional)
}

Lookup(name)   (Capability, error)  // known-name check with a helpful error
Names()        []string             // sorted, for help text
Validate(names []string) error      // alphabet + known; actionable errors
Expand(names)  (hosts, secretNames []string)  // union, sorted, deduped
```

A capability is a **preset over grants the session `Spec` already has**, not a
new enforcement primitive. `Expand` turns a capability list into the union of
hosts and secret names; `session.Spec.EffectiveHosts` / `EffectiveSecretNames`
fold that into the policy the deny-by-default firewall and keychain injection
already enforce. Adding a capability is a registry edit; nothing downstream
grows a new hole.

## Invariants

- **A capability is a grant.** A spec that names one is never zero-grant
  (`Spec.ZeroGrant` checks `Capabilities`), so `execute_code`'s no-approval
  auto-start can never acquire one, and every capability rides the approval
  summary (`Spec.Render`) and the digest (`Spec.Digest` folds both the names
  and their expanded hosts/secrets — so editing what `email-gmail` grants
  changes the digest and forces re-approval).
- **Only the union reaches enforcement.** Capability hosts flow through
  `EffectiveHosts` into `sandbox.Spec.Network.AllowHosts`; capability secrets
  flow through `EffectiveSecretNames` into resolution and the daemon's env
  injection. There is no capability-specific backend path.
- **Names are validated before use.** `Expand` silently skips unknown names
  (callers `Validate` first), so a typo fails at spec-build time with a listed
  set of supported names, never as a silent partial grant.

## What it does NOT do yet (see the pivot roadmap)

- **Scope enforcement.** `Scopes` (e.g. "never sends") are declared and
  approved but kept by the connector, not enforced at the egress layer — that
  needs host:port/SNI-granular egress (a foundations item).
- **Connector provisioning.** A capability today contributes hosts + secrets
  only; a capability that needs a pre-baked tool in the guest would compose
  with runtime `Setup` or base-image baking (not built).
- **Data-driven registry / versioning.** The set is Go code; a manifest with
  per-capability versions is future work.
