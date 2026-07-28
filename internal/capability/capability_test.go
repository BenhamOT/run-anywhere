package capability

import (
	"reflect"
	"testing"
)

func TestLookup(t *testing.T) {
	if _, err := Lookup("email-gmail"); err != nil {
		t.Errorf("Lookup(email-gmail): %v", err)
	}
	if _, err := Lookup("  EMAIL-GMAIL "); err != nil {
		t.Errorf("Lookup should trim + lowercase: %v", err)
	}
	if _, err := Lookup("nope"); err == nil {
		t.Error("Lookup(nope) should error")
	}
}

func TestValidate(t *testing.T) {
	if err := Validate([]string{"email-gmail", "llm-anthropic"}); err != nil {
		t.Errorf("Validate(known): %v", err)
	}
	if err := Validate(nil); err != nil {
		t.Errorf("Validate(nil): %v", err)
	}
	bad := [][]string{
		{"unknown-cap"},         // well-formed but not registered
		{"Email Gmail"},         // space + uppercase: bad alphabet
		{"../evil"},             // traversal shape
		{"email-gmail", "nope"}, // one good, one unknown → still rejected
	}
	for _, names := range bad {
		if err := Validate(names); err == nil {
			t.Errorf("Validate(%v) accepted an invalid set", names)
		}
	}
}

func TestExpandUnionsSortsDedupes(t *testing.T) {
	hosts, secrets := Expand([]string{"email-gmail", "llm-anthropic"})
	wantHosts := []string{
		"accounts.google.com",
		"api.anthropic.com",
		"gmail.googleapis.com",
		"oauth2.googleapis.com",
		"www.googleapis.com",
	}
	if !reflect.DeepEqual(hosts, wantHosts) {
		t.Errorf("hosts = %v, want %v", hosts, wantHosts)
	}
	wantSecrets := []string{"ANTHROPIC_API_KEY", "GMAIL_OAUTH_TOKEN"}
	if !reflect.DeepEqual(secrets, wantSecrets) {
		t.Errorf("secrets = %v, want %v", secrets, wantSecrets)
	}

	// A repeated capability must not duplicate its hosts.
	if h, _ := Expand([]string{"llm-anthropic", "llm-anthropic"}); len(h) != 1 {
		t.Errorf("Expand(dup) = %v, want a single host", h)
	}
	// Unknown names contribute nothing (Validate is the gate that rejects them).
	if h, s := Expand([]string{"nope"}); h != nil || s != nil {
		t.Errorf("Expand(unknown) = %v, %v, want nil, nil", h, s)
	}
}

// Canonical is what keeps a digest a function of the grants rather than of
// the spelling: case, surrounding space, order, and repeats must all collapse
// to one form. Empty must stay nil, so a capability-free spec's digest payload
// is unchanged.
func TestCanonicalCollapsesSpelling(t *testing.T) {
	want := []string{"email-gmail", "llm-anthropic"}
	for _, in := range [][]string{
		{"email-gmail", "llm-anthropic"},
		{"llm-anthropic", "email-gmail"},
		{"EMAIL-GMAIL", " Llm-Anthropic "},
		{"email-gmail", "email-gmail", "llm-anthropic"},
	} {
		if got := Canonical(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Canonical(%v) = %v, want %v", in, got, want)
		}
	}
	if got := Canonical(nil); got != nil {
		t.Errorf("Canonical(nil) = %v, want nil", got)
	}
	if got := Canonical([]string{}); got != nil {
		t.Errorf("Canonical(empty) = %v, want nil", got)
	}
}

func TestNamesSorted(t *testing.T) {
	names := Names()
	if len(names) < 2 {
		t.Fatalf("Names() = %v, want the registered set", names)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Errorf("Names() not sorted: %v", names)
		}
	}
}
