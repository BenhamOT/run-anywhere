package manifest

import (
	"strings"
	"testing"
)

// TestParseReference parses the canonical v1 acceptance-test manifest and
// checks every field. If this test fails, the deterministic path is broken.
func TestParseReference(t *testing.T) {
	m, err := ParseFile("testdata/reference.md")
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}

	if got, want := m.Name, "Financial Due Diligence Assistant"; got != want {
		t.Errorf("Name = %q, want %q", got, want)
	}
	if !strings.Contains(m.Description, "PowerPoint") || !strings.Contains(m.Description, "Upload .xlsx/.pdf/.docx") {
		t.Errorf("Description missing expected prose: %q", m.Description)
	}

	rt := m.Runtime
	if rt.Language != "python" || rt.Version != "3.12" || rt.Manager != "uv" {
		t.Errorf("Runtime = %+v, want python/3.12/uv", rt)
	}
	if rt.Raw != "python 3.12, managed with uv" {
		t.Errorf("Runtime.Raw = %q", rt.Raw)
	}

	if len(m.Install) != 1 || m.Install[0] != "uv sync" {
		t.Errorf("Install = %v, want [uv sync]", m.Install)
	}

	if len(m.Secrets) != 1 {
		t.Fatalf("Secrets = %+v, want exactly one", m.Secrets)
	}
	s := m.Secrets[0]
	if s.Name != "ANTHROPIC_API_KEY" || !s.Required {
		t.Errorf("Secret = %+v, want required ANTHROPIC_API_KEY", s)
	}
	// The description wraps across two lines in the source; both halves
	// must survive, joined.
	if !strings.Contains(s.Description, "console.anthropic.com") || !strings.Contains(s.Description, "extraction agents") {
		t.Errorf("Secret.Description = %q, missing wrapped continuation", s.Description)
	}

	if len(m.Network) != 1 || m.Network[0] != "api.anthropic.com" {
		t.Errorf("Network = %v, want [api.anthropic.com] (inline comment must be stripped)", m.Network)
	}
	if len(m.Data) != 1 || m.Data[0] != "jobs/" {
		t.Errorf("Data = %v, want [jobs/]", m.Data)
	}

	if len(m.Run) != 1 || m.Run[0] != "uv run uvicorn app.server:app --port 8000" {
		t.Errorf("Run = %v", m.Run)
	}
	if m.OpenURL != "http://localhost:8000" {
		t.Errorf("OpenURL = %q", m.OpenURL)
	}

	if err := m.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestParseOptionalSecretAndLists(t *testing.T) {
	src := `# Demo

## Requirements
- runtime: node 22
- install: npm ci
- secrets:
  - OPENWEATHER_KEY (optional) - nicer forecasts
- network: api.a.com, api.b.com
- data: uploads/, cache/

## Run
npm start
open: http://localhost:3000
`
	m, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if m.Runtime.Language != "node" || m.Runtime.Version != "22" || m.Runtime.Manager != "" {
		t.Errorf("Runtime = %+v", m.Runtime)
	}
	if len(m.Secrets) != 1 || m.Secrets[0].Required || m.Secrets[0].Name != "OPENWEATHER_KEY" {
		t.Errorf("Secrets = %+v, want optional OPENWEATHER_KEY", m.Secrets)
	}
	if len(m.Network) != 2 || m.Network[0] != "api.a.com" || m.Network[1] != "api.b.com" {
		t.Errorf("Network = %v", m.Network)
	}
	if len(m.Data) != 2 {
		t.Errorf("Data = %v", m.Data)
	}
	if err := m.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestParseIgnoresUnknownSectionsAndKeys(t *testing.T) {
	src := `# Demo

## Requirements
- runtime: python 3.12
- services: postgres 16   # v2 concept, must not break v1 parsers

## Notes
Anything can go here.

## Run
python -m http.server 8080
open: http://localhost:8080
`
	m, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if m.Runtime.Language != "python" {
		t.Errorf("Runtime = %+v", m.Runtime)
	}
	if err := m.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestStripComment(t *testing.T) {
	cases := []struct{ in, want string }{
		{"api.anthropic.com    # registries too", "api.anthropic.com"},
		{"jobs/ # comment", "jobs/"},
		{"http://host/page#anchor", "http://host/page#anchor"},
		{"# whole line", ""},
		{"no comment here", "no comment here"},
	}
	for _, c := range cases {
		if got := stripComment(c.in); got != c.want {
			t.Errorf("stripComment(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestValidateCatchesProblems(t *testing.T) {
	src := `# Bad App

## Requirements
- runtime: python 3.12
- data: ../escape
- network: https://not-a-hostname.com/path

## Run
open: not-a-url
`
	m, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	err = m.Validate()
	if err == nil {
		t.Fatal("Validate: want error, got nil")
	}
	ve, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("want *ValidationError, got %T", err)
	}
	for _, want := range []string{"serve command", "not-a-url", "../escape", "bare hostname"} {
		found := false
		for _, iss := range ve.Issues {
			if strings.Contains(iss, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no issue mentioning %q in %v", want, ve.Issues)
		}
	}
}
