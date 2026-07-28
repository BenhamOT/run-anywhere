package egress

import (
	"strings"
	"testing"
)

func TestParsePatternCanonicalises(t *testing.T) {
	// Every spelling on the left must collapse to the canonical form on
	// the right: Hosts feeds the approval digest, so "API.Anthropic.Com."
	// and "api.anthropic.com" must not be two different approvals.
	cases := map[string]string{
		"api.anthropic.com":   "api.anthropic.com",
		"API.Anthropic.Com":   "api.anthropic.com",
		"api.anthropic.com.":  "api.anthropic.com",
		"  api.anthropic.com": "api.anthropic.com",
		"EXAMPLE.com.":        "example.com",
		"*.Example.COM":       "*.example.com",
		"xn--80ak6aa92e.com":  "xn--80ak6aa92e.com",
		// An IPv4 literal stays an ordinary name — see ParsePattern's note.
		"93.184.216.34": "93.184.216.34",
	}
	for in, want := range cases {
		p, err := ParsePattern(in)
		if err != nil {
			t.Errorf("ParsePattern(%q) returned error: %v", in, err)
			continue
		}
		if got := p.String(); got != want {
			t.Errorf("ParsePattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParsePatternRejects(t *testing.T) {
	// Each of these is either a shape that over-grants or a shape that
	// means the caller passed something other than a hostname. Both must
	// fail loudly at approval time rather than resolve to something
	// surprising at enforcement time.
	for _, in := range []string{
		"",
		"   ",
		"*",
		"*.com",
		"*.",
		"a.*.com",
		"**.example.com",
		"*example.com",
		"exa*mple.com",
		"https://example.com",
		"example.com:443",
		"example.com/path",
		"user@example.com",
		"exam ple.com",
		"example..com",
		".example.com",
		"-example.com",
		"example-.com",
		"пример.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 200) + "com",
	} {
		if p, err := ParsePattern(in); err == nil {
			t.Errorf("ParsePattern(%q) = %q, want an error", in, p)
		}
	}
}

func TestPatternMatches(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "EXAMPLE.COM", true},
		{"example.com", "example.com.", true},
		{"example.com", "a.example.com", false},
		{"example.com", "notexample.com", false},
		{"example.com", "example.com.evil.test", false},

		// A wildcard covers exactly one label: no more, and not the
		// parent itself.
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "A.Example.Com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "xexample.com", false},
		{"*.example.com", "evil.test", false},
		// The suffix check must not be satisfied by a name that merely
		// ends in the same characters.
		{"*.example.com", "notexample.com", false},

		// Anything that is not a well-formed hostname matches nothing,
		// which matters because Matches is fed attacker-controlled SNI.
		{"example.com", "", false},
		{"example.com", "exam ple.com", false},
		{"example.com", "example.com:443", false},
		{"*.example.com", "..example.com", false},
	}
	for _, c := range cases {
		p, err := ParsePattern(c.pattern)
		if err != nil {
			t.Fatalf("ParsePattern(%q): %v", c.pattern, err)
		}
		if got := p.Matches(c.host); got != c.want {
			t.Errorf("ParsePattern(%q).Matches(%q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestPolicyHostsIsStableAndDeduped(t *testing.T) {
	// Hosts feeds Digest, so equal policies written differently must
	// produce byte-identical output regardless of input order.
	a, err := NewPolicy([]string{"b.example.com", "A.example.com.", "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPolicy([]string{"a.example.com", "B.EXAMPLE.COM"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example.com", "b.example.com"}
	for _, p := range []Policy{a, b} {
		got := p.Hosts()
		if len(got) != len(want) {
			t.Fatalf("Hosts() = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("Hosts() = %v, want %v", got, want)
			}
		}
	}
}

func TestZeroPolicyDeniesEverything(t *testing.T) {
	var p Policy
	if !p.IsEmpty() {
		t.Error("zero Policy should be empty")
	}
	if p.Hosts() != nil {
		t.Errorf("zero Policy Hosts() = %v, want nil", p.Hosts())
	}
	for _, h := range []string{"example.com", "localhost", ""} {
		if p.Allow(h) {
			t.Errorf("zero Policy allowed %q", h)
		}
	}
}

func TestPolicyAllow(t *testing.T) {
	p, err := NewPolicy([]string{"api.anthropic.com", "*.pythonhosted.org"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"api.anthropic.com", "files.pythonhosted.org"} {
		if !p.Allow(h) {
			t.Errorf("Allow(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"anthropic.com", "evil.test", "pythonhosted.org", "a.b.pythonhosted.org"} {
		if p.Allow(h) {
			t.Errorf("Allow(%q) = true, want false", h)
		}
	}
}

func TestPolicyMerge(t *testing.T) {
	base, err := NewPolicy([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	extra, err := NewPolicy([]string{"pypi.org", "api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	merged := base.Merge(extra)
	if got, want := strings.Join(merged.Hosts(), ","), "api.anthropic.com,pypi.org"; got != want {
		t.Errorf("Merge().Hosts() = %q, want %q", got, want)
	}
	// Merging with an empty policy must not widen or narrow anything.
	if got := base.Merge(Policy{}).Hosts(); len(got) != 1 || got[0] != "api.anthropic.com" {
		t.Errorf("Merge(empty).Hosts() = %v, want [api.anthropic.com]", got)
	}
	if got := (Policy{}).Merge(base).Hosts(); len(got) != 1 || got[0] != "api.anthropic.com" {
		t.Errorf("empty.Merge(base).Hosts() = %v, want [api.anthropic.com]", got)
	}
}

func TestWildcardAccessor(t *testing.T) {
	w, _ := ParsePattern("*.example.com")
	e, _ := ParsePattern("example.com")
	if !w.Wildcard() {
		t.Error("*.example.com should report Wildcard() true")
	}
	if e.Wildcard() {
		t.Error("example.com should report Wildcard() false")
	}
}
