# internal/egress — the egress policy language

What a hostname on the approval screen *means*, and whether a given
hostname matches it. Two packages:

- `internal/egress` — the language: `Pattern`, `Policy`, and matching.
- `internal/egress/registry` — the host tables behind the registry grant
  and behind toolchain provisioning.

## Why it is its own package

One `Policy` describes three things that must never disagree: the
allowlist a human approved, the digest that pins that approval, and the
check an enforcement point makes per connection. If those three derive
from different code — or from differently-spelled copies of the same
list — the approval screen stops being a promise.

So the package has **no I/O and no notion of where enforcement happens**.
Enforcement is expected to move (today an in-guest nftables ruleset,
later a guard matching TLS SNI, later still a host-side network stack);
keeping the language separate from its placement is what lets that happen
without changing what a human was shown.

Everything fails closed: a name that does not parse is not a name that
matches.

## Pattern

`ParsePattern(s)` canonicalises one allowlist entry — lowercased,
trailing dot stripped, syntax checked against RFC 1035 label rules.

- **Exact** — `api.anthropic.com`.
- **Single-label wildcard** — `*.pythonhosted.org` matches
  `files.pythonhosted.org`, but neither `pythonhosted.org` nor
  `a.b.pythonhosted.org`. That is the PKIX and cookie-domain convention,
  and more to the point it is how a human reads the pattern off the
  approval screen.

Refused, and why:

| Input | Reason |
| --- | --- |
| `*.com`, `**.example.com`, `a.*.com` | over-grant by an amount nobody can eyeball |
| `https://host`, `host:443`, `host/path` | not a bare hostname — a scheme, port, or path means the caller passed something else |
| non-ASCII | a homograph in an approval summary attacks the one human gate this product has; pass punycode (`xn--`) |
| over-long names/labels | far more likely an injection attempt than a typo |

A bare IPv4 literal is deliberately still accepted: that is what today's
resolve-and-pin firewall does with it. Under name-based enforcement it
will simply never match a presented hostname — the correct fail-closed
outcome.

## Policy

`NewPolicy(entries)` parses, dedupes by canonical form, and sorts, so two
spellings of one policy produce one identical `Policy` — which is what
lets `Hosts()` feed an approval digest. `MustPolicy` is the same for
RunAnywhere-authored constants (registry tables, tests) and panics on a
malformed entry, which can only be a bug in this repo.

- `Allow(host)` — the per-connection check.
- `Hosts()` — canonical allowlist as written, for the summary and digest;
  its ordering must stay stable.
- `Patterns()` — for callers that must distinguish wildcards from exact
  names (the vz firewall renderer does).
- `Merge(other)` — union, re-canonicalised; how a session's approved
  allowlist combines with a phase's extra hosts without either side
  knowing the other's spelling.
- The **zero `Policy` denies everything**, which is the right default for
  a spec that granted no egress.

## Who canonicalises, and where

`session.Spec.Validate()` canonicalises `AllowHosts` **in place**, so
`Digest`, `Render`, and the backend can never disagree about what was
approved. `Digest` canonicalises again independently, so a spec built in
code — a test, a future caller — cannot produce a digest that disagrees
with the one a human approved. (`internal/capability` does the same for
capability names via `Canonical`.)

**Wildcards parse but are currently refused twice**: by `Spec.Validate`
and by the vz firewall renderer. The language accepts them because a
name-aware enforcement layer will use them; today's backend resolves
names to addresses at apply time and cannot express one. An entry that
reads as a grant on the approval screen while enforcing nothing is worse
than a session that fails to start.

## registry — the host tables

`internal/egress/registry` exists so that "this session may install
packages" stops meaning "this session may reach the entire internet".

- `Hosts(packageManager)` / `HostNames(packageManager)` — what one
  package manager fetches from: pip → `pypi.org`,
  `files.pythonhosted.org`; npm → `registry.npmjs.org`; gem →
  `rubygems.org`, `index.rubygems.org`. An **unknown manager returns an
  empty policy** — unknown means denied.
- `Provision()` — what the toolchain's own setup commands reach: the
  Ubuntu apt mirrors, plus `astral.sh` and GitHub for the uv installer.
  Distinct from installs, because these run for every session with a
  runtime, including ones that declared no packages.
- `Managers()` — for the test asserting the table stays in step with
  `internal/toolchain`.

Go and Rust are absent on purpose: neither runtime declares a
`PackageManager` today, so an entry would be an unenforced claim. Add
`proxy.golang.org` / `crates.io` when toolchain grows those installers,
not before.

Two honest limits belong on the approval screen next to these names.
A registry allowlist narrows **network reach, not code provenance** — an
agent-chosen package still pulls arbitrary code into the guest, which is
why the package list rides the digest separately. And several entries are
shared CDN or blob-store front ends serving far more than one project's
artifacts; they are the addresses the package managers actually use, not
a claim of tight scoping.

## Related

[sandbox](sandbox.md) for `NetworkPolicy.EgressFor(phase)`, which maps a
command's phase onto one of these policies, and for the known gap that
the provision phase is not yet firewalled.
