# internal/egress — the egress policy language

This package defines what a hostname on the approval screen *means*, and
decides if a given hostname matches it. There are two packages:

- `internal/egress` — the language: `Pattern`, `Policy`, and the match
  rules.
- `internal/egress/registry` — the host tables for the registry grant and
  for toolchain provisioning.

## Why it is its own package

One `Policy` describes three things that must always agree: the allowlist
that a human approved, the digest that locks that approval, and the check
that an enforcement point makes for each connection. If those three come
from different code — or from two copies of one list with different
spellings — the approval screen stops being a promise.

Thus the package has **no I/O and no knowledge of where enforcement
happens**. The enforcement point will move (today an nftables ruleset in
the guest, later a guard that matches TLS SNI, later a network stack on
the host). Because the language is separate from its location, the
enforcement point can move without a change to what the human saw.

Everything fails closed: a name that does not parse is a name that does
not match.

## Pattern

`ParsePattern(s)` makes one allowlist entry canonical. It changes the
name to lowercase, removes a dot at the end, and checks the syntax
against the RFC 1035 label rules.

- **Exact** — `api.anthropic.com`.
- **Single-label wildcard** — `*.pythonhosted.org` matches
  `files.pythonhosted.org`. It does not match `pythonhosted.org` or
  `a.b.pythonhosted.org`. This is the PKIX and cookie-domain convention.
  More important: this is how a human reads the pattern on the approval
  screen.

The parser refuses these inputs:

| Input | Reason |
| --- | --- |
| `*.com`, `**.example.com`, `a.*.com` | a grant too wide for a human to measure |
| `https://host`, `host:443`, `host/path` | not a bare hostname — a scheme, port, or path means the caller passed a different thing |
| non-ASCII | a homograph in an approval summary attacks the one human gate this product has; pass punycode (`xn--`) |
| very long names or labels | more probably an injection attempt than a typing error |

The parser accepts a bare IPv4 literal. This is intentional: the current
resolve-and-pin firewall can use it. Under name-based enforcement, the
literal will never match a given hostname. That is the correct
fail-closed result.

## Policy

`NewPolicy(entries)` parses the entries, removes duplicates by canonical
form, and sorts them. Thus two spellings of one policy make one identical
`Policy`, and `Hosts()` can supply an approval digest. `MustPolicy` is
the same function for constants that RunAnywhere wrote (registry tables,
tests). It panics on a bad entry, because a bad entry there can only be a
bug in this repo.

- `Allow(host)` — the check for each connection.
- `Hosts()` — the canonical allowlist, for the summary and the digest.
  Its order must stay stable.
- `Patterns()` — for callers that must know wildcards from exact names
  (the vz firewall renderer does).
- `Merge(other)` — the union, made canonical again. This is how a
  session's approved allowlist combines with the extra hosts of a phase,
  and neither side has to know the other's spelling.
- The **zero `Policy` denies everything**. That is the correct default
  for a spec that granted no egress.

## Where the names become canonical

`session.Spec.Validate()` makes `AllowHosts` canonical **in place**. Thus
`Digest`, `Render`, and the backend can never disagree about what was
approved. `Digest` makes the names canonical again, independently. Thus a
spec built in code — a test, a future caller — cannot make a digest that
disagrees with the one a human approved. (`internal/capability` does the
same for capability names with `Canonical`.)

**Wildcards parse, but two checks refuse them today**: `Spec.Validate`
and the vz firewall renderer. The language accepts them because a
name-aware enforcement layer will use them. Today's vz backend resolves
names to addresses when it applies the rules, so it cannot express a
wildcard. An entry that shows as a grant on the approval screen, but that
enforces nothing, is worse than a session that does not start.

## registry — the host tables

`internal/egress/registry` exists so that "this session may install
packages" does not mean "this session may reach the full internet".

- `Hosts(packageManager)` / `HostNames(packageManager)` — the hosts that
  one package manager downloads from: pip → `pypi.org`,
  `files.pythonhosted.org`; npm → `registry.npmjs.org`; gem →
  `rubygems.org`, `index.rubygems.org`. An **unknown manager returns an
  empty policy** — unknown means denied.
- `Provision()` — the hosts that the toolchain's own setup commands
  reach: the Ubuntu apt mirrors, plus `astral.sh` and GitHub for the uv
  installer. This set is separate from installs, because these commands
  run for each session with a runtime, also when the spec declared no
  packages.
- `Managers()` — for the test that keeps the table in step with
  `internal/toolchain`.

Go and Rust are absent, and this is intentional: those runtimes declare
no `PackageManager` today, so an entry would be a claim with no
enforcement. Add `proxy.golang.org` / `crates.io` when the toolchain gets
those installers, not before.

Two honest limits go on the approval screen next to these names. First, a
registry allowlist limits **network reach, not code source**: a package
that the agent chose still pulls unknown code into the guest. This is why
the package list goes into the digest separately. Second, several entries
are shared CDN or blob-store front ends that serve much more than one
project's files. They are the addresses that the package managers use,
not a claim of a tight scope.

## Related

See [sandbox](sandbox.md) for `NetworkPolicy.EgressFor(phase)`, which
maps the phase of a command onto one of these policies, and for the known
gap: the provision phase has no firewall yet on the vz backend.
