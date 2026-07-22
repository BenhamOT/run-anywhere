package toolchain

import (
	"strings"
	"testing"
)

func TestLookupAliases(t *testing.T) {
	cases := map[string]string{
		"":           "none",
		"none":       "none",
		"python":     "python3",
		"python3":    "python3",
		"python3.12": "python3",
		"Python3":    "python3",
		"uv":         "python+uv",
		"python+uv":  "python+uv",
		"node":       "node",
	}
	for in, want := range cases {
		rt, err := Lookup(in)
		if err != nil {
			t.Errorf("Lookup(%q): %v", in, err)
			continue
		}
		if rt.Name != want {
			t.Errorf("Lookup(%q).Name = %q, want %q", in, rt.Name, want)
		}
	}
}

func TestLookupUnknown(t *testing.T) {
	_, err := Lookup("cobol74")
	if err == nil {
		t.Fatal("Lookup accepted an unknown runtime")
	}
	if !strings.Contains(err.Error(), "python3") {
		t.Errorf("error should list the supported runtimes: %v", err)
	}
}

func TestRunFile(t *testing.T) {
	py, _ := Lookup("python3")
	if got := py.RunFile("/app/x.py"); got != "python3 /app/x.py" {
		t.Errorf("RunFile = %q", got)
	}
	none, _ := Lookup("none")
	if got := none.RunFile("/app/x"); got != "" {
		t.Errorf("none runtime RunFile = %q, want empty", got)
	}
}

// The uv runtime must keep producing exactly what plan.Build always
// emitted for python+uv manifests — these strings are load-bearing for
// existing approved plans.
func TestUvRuntimeShape(t *testing.T) {
	rt, err := Lookup("uv")
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Setup) != 1 || !strings.Contains(rt.Setup[0], "astral.sh/uv/install.sh") {
		t.Errorf("Setup = %v", rt.Setup)
	}
	if rt.Env["UV_PROJECT_ENVIRONMENT"] != "$HOME/.runanywhere/venv" {
		t.Errorf("Env = %v", rt.Env)
	}
}
