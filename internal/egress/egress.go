// Package egress is the policy language for sandbox network egress: what a
// hostname on the approval screen means, and whether a given hostname
// matches it.
//
// It deliberately has no I/O and no notion of where enforcement happens.
// One Policy describes three things that must never disagree: the
// allowlist a human approved, the digest that pins that approval, and the
// check an enforcement point makes per connection. Enforcement is expected
// to move — today an in-guest firewall, later a guard matching TLS SNI,
// later still a host-side network stack — so keeping the language separate
// from its placement is what lets that happen without changing what a
// human was shown.
//
// Everything here fails closed: a name that does not parse is not a name
// that matches.
package egress

import (
	"fmt"
	"sort"
	"strings"
)

// Length limits from RFC 1035. They are enforced because an
// over-long name is far more likely to be an injection attempt than a typo.
const (
	maxNameLen  = 253
	maxLabelLen = 63
)

// Pattern is one canonical entry in an egress allowlist: either an exact
// hostname ("api.anthropic.com") or a single-label wildcard
// ("*.pythonhosted.org").
type Pattern struct {
	// host is the canonical name, without any wildcard prefix.
	host string
	// wildcard reports that host is the parent domain of the match rather
	// than the match itself.
	wildcard bool
}

// ParsePattern canonicalises one allowlist entry: lowercased, trailing dot
// stripped, syntactically checked.
//
// A wildcard takes exactly one leading "*." and matches exactly one label —
// *.example.com matches a.example.com, but neither example.com nor
// a.b.example.com. That is the PKIX and cookie-domain convention, and more
// to the point it is how a human reads the pattern off the approval screen.
// Multi-label forms ("*.com", "**.example.com", "a.*.com") over-grant by an
// amount nobody can eyeball, so they are refused rather than supported.
//
// Names must be ASCII; an internationalised name has to arrive already
// punycoded. A homograph in an approval summary attacks the one human gate
// this product has, so the parser will not render one.
//
// Note what is deliberately still accepted: a bare IPv4 literal parses as
// an ordinary name, because that is what today's resolve-and-pin firewall
// does with it. Under name-based enforcement it will simply never match a
// presented hostname, which is the correct fail-closed outcome.
func ParsePattern(s string) (Pattern, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return Pattern{}, fmt.Errorf("empty host in egress allowlist")
	}

	// Reject the shapes that mean the caller passed something other than a
	// hostname, before label checks turn them into confusing label errors.
	if i := strings.IndexAny(raw, ":/?#@ \t"); i >= 0 {
		return Pattern{}, fmt.Errorf("egress host %q must be a bare hostname — no scheme, port, path, or credentials", s)
	}

	wildcard := false
	if rest, ok := strings.CutPrefix(raw, "*."); ok {
		wildcard = true
		raw = rest
	}
	if strings.Contains(raw, "*") {
		return Pattern{}, fmt.Errorf("egress host %q: a wildcard is only allowed as a single leading \"*.\" (e.g. *.example.com)", s)
	}

	host, err := canonName(raw)
	if err != nil {
		return Pattern{}, fmt.Errorf("egress host %q: %w", s, err)
	}
	// A wildcard needs a parent specific enough to be meaningful: "*.com"
	// grants an entire TLD, which no approval screen can convey honestly.
	if wildcard && strings.Count(host, ".") < 1 {
		return Pattern{}, fmt.Errorf("egress host %q is too broad — a wildcard needs at least two labels under it (e.g. *.example.com)", s)
	}
	return Pattern{host: host, wildcard: wildcard}, nil
}

// canonName lowercases, strips one trailing dot, and checks that what
// remains is a syntactically valid ASCII hostname.
func canonName(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" {
		return "", fmt.Errorf("not a hostname")
	}
	if len(s) > maxNameLen {
		return "", fmt.Errorf("longer than %d characters", maxNameLen)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return "", fmt.Errorf("has an empty label")
		}
		if len(label) > maxLabelLen {
			return "", fmt.Errorf("label %q is longer than %d characters", label, maxLabelLen)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("label %q starts or ends with a hyphen", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			default:
				if c >= 0x80 {
					return "", fmt.Errorf("must be ASCII — pass an internationalised name in its punycode (xn--) form")
				}
				return "", fmt.Errorf("contains %q, which is not valid in a hostname", string(rune(c)))
			}
		}
	}
	return s, nil
}

// String renders the pattern the way it is written on the approval screen
// and stored in the spec.
func (p Pattern) String() string {
	if p.wildcard {
		return "*." + p.host
	}
	return p.host
}

// Wildcard reports whether this pattern covers sub-domains rather than one
// exact name.
func (p Pattern) Wildcard() bool { return p.wildcard }

// Matches reports whether host is covered by this pattern. host is
// canonicalised first, so a caller may pass a name straight off the wire
// (a TLS SNI value, an HTTP Host header) without pre-cleaning it; anything
// that is not a well-formed hostname matches nothing.
func (p Pattern) Matches(host string) bool {
	h, err := canonName(host)
	if err != nil {
		return false
	}
	if !p.wildcard {
		return h == p.host
	}
	// Exactly one label under the parent: strip the parent suffix and
	// require what is left to be a single non-empty label.
	suffix := "." + p.host
	sub, ok := strings.CutSuffix(h, suffix)
	if !ok || sub == "" {
		return false
	}
	return !strings.Contains(sub, ".")
}

// Policy is an egress allowlist: a set of patterns, plus the deny-by-default
// rule that anything unmatched is refused. The zero Policy denies everything,
// which is the correct default for a spec that granted no egress.
type Policy struct {
	patterns []Pattern
}

// NewPolicy parses and canonicalises an allowlist. Entries are deduped by
// their canonical form and sorted, so two spellings of the same policy
// produce one identical Policy — which is what lets Hosts feed an approval
// digest.
func NewPolicy(entries []string) (Policy, error) {
	seen := make(map[string]Pattern, len(entries))
	for _, e := range entries {
		p, err := ParsePattern(e)
		if err != nil {
			return Policy{}, err
		}
		seen[p.String()] = p
	}
	if len(seen) == 0 {
		return Policy{}, nil
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Pattern, len(keys))
	for i, k := range keys {
		out[i] = seen[k]
	}
	return Policy{patterns: out}, nil
}

// MustPolicy is NewPolicy for RunAnywhere-authored constants (registry host
// tables, tests). It panics on a malformed entry, which can only be a bug in
// this repo — never agent or user input.
func MustPolicy(entries []string) Policy {
	p, err := NewPolicy(entries)
	if err != nil {
		panic("egress: bad built-in policy: " + err.Error())
	}
	return p
}

// Allow reports whether egress to host is permitted.
func (p Policy) Allow(host string) bool {
	for _, pat := range p.patterns {
		if pat.Matches(host) {
			return true
		}
	}
	return false
}

// Hosts is the canonical allowlist as written: sorted, deduped, wildcards
// rendered with their "*." prefix. This is the form that goes in the
// approval summary and the digest, so its ordering must stay stable.
func (p Policy) Hosts() []string {
	if len(p.patterns) == 0 {
		return nil
	}
	out := make([]string, len(p.patterns))
	for i, pat := range p.patterns {
		out[i] = pat.String()
	}
	return out
}

// Patterns exposes the parsed entries for callers that need to distinguish
// wildcards from exact names.
func (p Policy) Patterns() []Pattern {
	return append([]Pattern(nil), p.patterns...)
}

// IsEmpty reports a policy that permits no egress at all.
func (p Policy) IsEmpty() bool { return len(p.patterns) == 0 }

// Merge returns the union of two policies, re-canonicalised. It is how a
// session's approved allowlist is combined with a phase's extra hosts
// (registry or provisioning) without either side having to know the other's
// spelling.
func (p Policy) Merge(other Policy) Policy {
	if other.IsEmpty() {
		return p
	}
	if p.IsEmpty() {
		return other
	}
	return MustPolicy(append(p.Hosts(), other.Hosts()...))
}
