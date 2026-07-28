// Package capability maps a named agent capability — "email-gmail",
// "llm-anthropic" — onto the concrete grants a session needs to use it: an
// egress allowlist scoped to that service's hosts, and the secret names its
// connector reads. It is a data registry with validators and no side effects,
// the same shape as internal/toolchain.
//
// A capability is a *preset over grants the session Spec already has*, not a
// new enforcement primitive. Expand turns a capability list into the union of
// hosts and secret names it contributes; the session layer folds those into
// the Spec's egress allowlist (enforced by the deny-by-default firewall) and
// its injected secrets (resolved from the keychain). Nothing here reaches a
// backend directly.
//
// Bundling {hosts + secrets + scopes} under one approved name is the point:
// the approval screen can say "this agent has the EMAIL capability, scoped to
// the Gmail API, and it drafts but never sends" instead of listing raw
// hostnames a human has to recognise. Because a capability grants egress and a
// secret, a session that names one is never zero-grant — it always rides the
// approval digest.
package capability

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Capability is one named bundle of grants an agent-in-a-box can be given.
type Capability struct {
	// Name is the canonical identifier, on the session-name alphabet so it
	// can appear in CLI flags and digests unquoted.
	Name string
	// Summary is the one-line description shown on the approval screen.
	Summary string
	// Scopes are human-readable verbs the capability covers — what the agent
	// can and cannot do with it. These are declared and approved; today they
	// are enforced by the connector, not by RunAnywhere (see docs/capability.md).
	Scopes []string
	// Hosts is the egress allowlist this capability adds to the session. The
	// firewall (internal/sandbox/vz) confines the guest to exactly these
	// (plus any explicit --allow hosts), everything else denied.
	Hosts []string
	// SecretNames are the secrets the connector reads, injected as env vars
	// by name — values resolved from the keychain, never on disk or in argv.
	SecretNames []string
	// Setup points at human setup instructions (a docs path or URL); optional.
	Setup string
}

// validName is the capability-name alphabet: lowercase letters, digits, and
// hyphens — same as session names, so a capability is safe in a --capability
// flag and in the approval digest without quoting.
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// capabilities is the supported set, keyed by canonical name. Adding an entry
// is how a new connector becomes grantable; changing an existing entry's Hosts
// or SecretNames changes what it grants, so it changes every session digest
// that names it (see session.Spec.Digest) — a deliberate re-approval event.
var capabilities = map[string]Capability{
	"email-gmail": {
		Name:    "email-gmail",
		Summary: "Read Gmail and save draft replies — never sends",
		Scopes: []string{
			"read messages and threads",
			"create draft replies",
			"NEVER sends — the agent has no send scope",
		},
		// Gmail REST API, plus the Google OAuth token/consent hosts a
		// connector needs to exchange or refresh its access token.
		Hosts: []string{
			"gmail.googleapis.com",
			"oauth2.googleapis.com",
			"accounts.google.com",
			"www.googleapis.com",
		},
		SecretNames: []string{"GMAIL_OAUTH_TOKEN"},
		Setup:       "examples/email-agent/README.md",
	},
	"llm-anthropic": {
		Name:    "llm-anthropic",
		Summary: "Call the Anthropic API — the agent's own reasoning",
		Scopes:  []string{"POST /v1/messages"},
		// RunAnywhere itself makes no model call; this scopes egress and a
		// key for an LLM call the *guest* agent makes from inside the box.
		Hosts:       []string{"api.anthropic.com"},
		SecretNames: []string{"ANTHROPIC_API_KEY"},
		Setup:       "https://console.anthropic.com/",
	},
}

// Lookup resolves a capability name to its definition, with an error that
// lists the supported names when the request is unknown.
func Lookup(name string) (Capability, error) {
	c, ok := capabilities[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return Capability{}, fmt.Errorf("unknown capability %q — supported: %s", name, strings.Join(Names(), ", "))
	}
	return c, nil
}

// Names lists the canonical capability names, sorted — for help text.
func Names() []string {
	names := make([]string, 0, len(capabilities))
	for n := range capabilities {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Validate checks that every requested capability name is well-formed and
// known, so a bad --capability fails at spec build time with an actionable
// error rather than silently granting nothing later.
func Validate(names []string) error {
	for _, n := range names {
		key := strings.ToLower(strings.TrimSpace(n))
		if !validName.MatchString(key) {
			return fmt.Errorf("invalid capability name %q — lowercase letters, digits, and hyphens only", n)
		}
		if _, ok := capabilities[key]; !ok {
			return fmt.Errorf("unknown capability %q — supported: %s", n, strings.Join(Names(), ", "))
		}
	}
	return nil
}

// Canonical returns the capability list in the one spelling that stands for a
// given set of grants: lowercased, trimmed, deduped, sorted. Empty in, nil out.
//
// It exists for the same reason egress.Policy canonicalises hostnames. A
// digest has to be a function of what was *granted*, not of how the agent
// happened to type it — otherwise "email-gmail", "EMAIL-GMAIL", and the same
// name listed twice produce three digests for one identical policy, and the
// re-approval that follows teaches a human that digest mismatches are noise.
// Lookup and Expand already fold case, so this only makes the spec and the
// digest agree with them.
func Canonical(names []string) []string {
	set := make(map[string]struct{}, len(names))
	for _, n := range names {
		set[strings.ToLower(strings.TrimSpace(n))] = struct{}{}
	}
	return sortedKeys(set)
}

// Expand returns the union of hosts and secret names contributed by the named
// capabilities, each sorted and deduped. Unknown names contribute nothing —
// callers Validate first, so an unknown here is a caller bug, not a grant that
// silently widens egress.
func Expand(names []string) (hosts, secretNames []string) {
	hostSet := map[string]struct{}{}
	secretSet := map[string]struct{}{}
	for _, n := range names {
		c, ok := capabilities[strings.ToLower(strings.TrimSpace(n))]
		if !ok {
			continue
		}
		for _, h := range c.Hosts {
			hostSet[h] = struct{}{}
		}
		for _, s := range c.SecretNames {
			secretSet[s] = struct{}{}
		}
	}
	return sortedKeys(hostSet), sortedKeys(secretSet)
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
