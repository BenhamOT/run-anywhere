package plan

import (
	"testing"

	"runanywhere/internal/manifest"
)

func TestBuildFromReference(t *testing.T) {
	m, err := manifest.ParseFile("../manifest/testdata/reference.md")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Build(m)
	if err != nil {
		t.Fatal(err)
	}
	if p.Port != 8000 {
		t.Errorf("Port = %d, want 8000", p.Port)
	}
	if len(p.InstallSteps) != 1 || p.InstallSteps[0] != "uv sync" {
		t.Errorf("InstallSteps = %v", p.InstallSteps)
	}
	if len(p.RunCommands) != 1 {
		t.Errorf("RunCommands = %v", p.RunCommands)
	}
	if p.Network.AllowRegistries {
		t.Error("runtime network policy must not allow registries")
	}
	if len(p.Network.AllowHosts) != 1 || p.Network.AllowHosts[0] != "api.anthropic.com" {
		t.Errorf("AllowHosts = %v", p.Network.AllowHosts)
	}
}

func TestPortDefaults(t *testing.T) {
	cases := []struct {
		url  string
		want int
	}{
		{"http://localhost:3000", 3000},
		{"http://localhost", 80},
		{"https://localhost", 443},
	}
	for _, c := range cases {
		got, err := portFromURL(c.url)
		if err != nil {
			t.Errorf("portFromURL(%q): %v", c.url, err)
			continue
		}
		if got != c.want {
			t.Errorf("portFromURL(%q) = %d, want %d", c.url, got, c.want)
		}
	}
}
