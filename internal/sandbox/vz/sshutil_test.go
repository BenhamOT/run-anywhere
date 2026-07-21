package vz

import (
	"strings"
	"testing"

	"runanywhere/internal/sandbox"
)

func TestShellQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "'plain'"},
		{"has space", "'has space'"},
		{"don't", `'don'\''t'`},
		{"a;rm -rf /", "'a;rm -rf /'"},
	}
	for _, c := range cases {
		if got := shellQuote(c.in); got != c.want {
			t.Errorf("shellQuote(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestBuildScript(t *testing.T) {
	spec := sandbox.Spec{
		Env:       map[string]string{"API_KEY": "s3cr'et"},
		ExpandEnv: map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/.runanywhere/venv"},
	}
	cmd := sandbox.Command{Shell: "uv sync", ExtraEnv: map[string]string{"EXTRA": "1"}}
	script := buildScript(spec, cmd, "/app")

	for _, want := range []string{
		`cd '/app' || exit 97`,
		`export 'API_KEY=s3cr'\''et'`,
		`export 'EXTRA=1'`,
		// Expandable env keeps $HOME unescaped inside double quotes.
		`export "UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv"`,
		"$HOME/.local/bin",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(script), "uv sync") {
		t.Errorf("command must be last:\n%s", script)
	}
}

func TestGenerateSSHKey(t *testing.T) {
	signer, authorized, _, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	if signer.PublicKey().Type() != "ssh-ed25519" {
		t.Errorf("key type = %s", signer.PublicKey().Type())
	}
	if !strings.HasPrefix(authorized, "ssh-ed25519 ") {
		t.Errorf("authorized key line = %q", authorized)
	}
}
