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
		"js":         "node",
		"javascript": "node",
		"sh":         "bash",
		"shell":      "bash",
		"bash":       "bash",
		"golang":     "go",
		"go":         "go",
		"rust":       "rust",
		"ruby":       "ruby",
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
	cases := map[string]string{
		"python3": "python3 /app/x",
		"node":    "node /app/x",
		"bash":    "bash /app/x",
		"go":      "go run /app/x",
		"ruby":    "ruby /app/x",
	}
	for name, want := range cases {
		rt, _ := Lookup(name)
		if got := rt.RunFile("/app/x"); got != want {
			t.Errorf("%s RunFile = %q, want %q", name, got, want)
		}
	}
	if got := rt(t, "rust").RunFile("/app/x.rs"); !strings.Contains(got, "rustc") || !strings.Contains(got, "/app/x.rs") {
		t.Errorf("rust RunFile = %q", got)
	}
	none, _ := Lookup("none")
	if got := none.RunFile("/app/x"); got != "" {
		t.Errorf("none runtime RunFile = %q, want empty", got)
	}
}

func rt(t *testing.T, name string) Runtime {
	t.Helper()
	r, err := Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The uv runtime must keep producing exactly these strings — they are
// load-bearing for existing sessions and prebuilt base images.
func TestUvRuntimeShape(t *testing.T) {
	r := rt(t, "uv")
	if len(r.Setup) != 1 || !strings.Contains(r.Setup[0], "astral.sh/uv/install.sh") {
		t.Errorf("Setup = %v", r.Setup)
	}
	if r.Env["UV_PROJECT_ENVIRONMENT"] != "$HOME/.runanywhere/venv" {
		t.Errorf("Env = %v", r.Env)
	}
}

// Setup for apt-provisioned runtimes must be idempotent (guarded by a
// probe) so prebuilt base images skip the work.
func TestSetupIsGuarded(t *testing.T) {
	for _, name := range []string{"node", "go", "rust", "ruby"} {
		for _, step := range rt(t, name).Setup {
			if !strings.Contains(step, "command -v") {
				t.Errorf("%s setup step is not probe-guarded: %q", name, step)
			}
		}
	}
	for _, name := range []string{"python3", "bash", "none"} {
		if len(rt(t, name).Setup) != 0 {
			t.Errorf("%s should need no setup (ships with the base image)", name)
		}
	}
}

func TestInstallCommand(t *testing.T) {
	cases := []struct {
		runtime string
		pkgs    []string
		want    []string
	}{
		{"python3", []string{"requests", "numpy==2.1"}, []string{"pip3 install", "--user", "'requests' 'numpy==2.1'"}},
		{"python+uv", []string{"httpx[http2]"}, []string{"pip3 install", "'httpx[http2]'"}},
		{"node", []string{"@scope/pkg@4", "lodash"}, []string{"npm install -g", "'@scope/pkg@4' 'lodash'"}},
		{"ruby", []string{"nokogiri"}, []string{"gem install --user-install", "'nokogiri'"}},
	}
	for _, c := range cases {
		cmd, err := rt(t, c.runtime).InstallCommand(c.pkgs)
		if err != nil {
			t.Errorf("%s InstallCommand(%v): %v", c.runtime, c.pkgs, err)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(cmd, w) {
				t.Errorf("%s install command missing %q: %s", c.runtime, w, cmd)
			}
		}
	}
}

func TestInstallCommandRejectsUnsafeNames(t *testing.T) {
	bad := []string{
		"", "-e", "--index-url=https://evil.example", "a b",
		"pkg; rm -rf /", "pkg$(id)", "pkg'--", "pkg\"x", "pkg|id", "pkg&",
	}
	py := rt(t, "python3")
	for _, p := range bad {
		if _, err := py.InstallCommand([]string{p}); err == nil {
			t.Errorf("InstallCommand accepted unsafe package %q", p)
		}
	}
}

func TestInstallCommandNeedsAnInstaller(t *testing.T) {
	for _, name := range []string{"bash", "go", "rust", "none"} {
		r := rt(t, name)
		if r.PackageManager != "" {
			t.Errorf("%s unexpectedly has a package manager", name)
		}
		if _, err := r.InstallCommand([]string{"x"}); err == nil {
			t.Errorf("%s InstallCommand should refuse (no installer)", name)
		}
		if err := r.ValidatePackages([]string{"x"}); err == nil {
			t.Errorf("%s ValidatePackages should refuse (no installer)", name)
		}
		// No packages requested is always fine.
		if err := r.ValidatePackages(nil); err != nil {
			t.Errorf("%s ValidatePackages(nil): %v", name, err)
		}
	}
}
