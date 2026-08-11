# internal/capability — named agent capabilities

A capability is a **named set of grants** for an agent that runs *inside*
a box. The set contains a scoped egress allowlist plus the secret names
that the connector reads. `email-gmail` means: reach the Gmail API, read
`GMAIL_OAUTH_TOKEN`, and (by contract) make drafts but never send.
`llm-anthropic` means: reach `api.anthropic.com` and read
`ANTHROPIC_API_KEY`.

This surface is the base of RunAnywhere's change of direction: from "a
code sandbox that coding agents send code into" to "an isolated
environment that an agent runs *in*, scoped to a job" (Docker Desktop for
agents). RunAnywhere keeps no keys and makes no LLM call. The agent does
its own reasoning inside the box. A capability only declares, in a clear
and approvable form, what that box can touch.

## Model

The package is a data registry with validators and **no side effects**.
It has the same shape as `internal/toolchain`. It never touches a backend
directly.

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

A capability is a **preset over grants that the session `Spec` already
has**. It is not a new enforcement primitive. `Expand` changes a
capability list into the union of hosts and secret names.
`session.Spec.EffectiveHosts` and `EffectiveSecretNames` fold that union
into the policy that the deny-by-default firewall and the keychain
injection already enforce. To add a capability, you edit the registry.
No downstream component gets a new hole.

## Invariants

- **A capability is a grant.** A spec that names one is never zero-grant
  (`Spec.ZeroGrant` examines `Capabilities`). Thus the no-approval
  auto-start of `execute_code` can never get one. Each capability goes on
  the approval summary (`Spec.Render`) and into the digest. `Spec.Digest`
  folds in the names AND the expanded hosts and secrets. Thus a change to
  what `email-gmail` grants changes the digest and causes a new approval.
- **Only the union reaches enforcement.** Capability hosts flow through
  `EffectiveHosts` into `sandbox.Spec.Network.AllowHosts`. Capability
  secrets flow through `EffectiveSecretNames` into resolution and the
  daemon's environment injection. There is no backend path that is
  special to capabilities.
- **Names get validation before use.** `Expand` skips unknown names
  without a message, because callers run `Validate` first. Thus an error
  in a name fails when the spec is built, with a list of the supported
  names. It never becomes a silent partial grant.

## Functions that are NOT built yet (see the roadmap)

- **Scope enforcement.** The `Scopes` (for example "never sends") are
  declared and approved, but the connector keeps them. The egress layer
  does not enforce them. That needs egress control at the level of
  host:port or SNI (a foundations item).
- **Connector provisioning.** Today a capability gives hosts and secrets
  only. A capability that needs a tool in the guest would use the runtime
  `Setup` or a prepared base image (not built).
- **Data-driven registry and versions.** The set is Go code. A manifest
  with a version for each capability is future work.
