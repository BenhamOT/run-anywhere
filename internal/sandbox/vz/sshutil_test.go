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
		// The caller's command runs in a session of its own, so a
		// cancelled exec has a whole tree to kill rather than just the
		// shell sshd forked.
		`exec setsid -w bash -c "$__ra_payload"`,
	} {
		if !strings.Contains(script.Text, want) {
			t.Errorf("script missing %q:\n%s", want, script.Text)
		}
	}
	if script.PIDFile == "" || !strings.HasPrefix(script.PIDFile, guestExecDir+"/") {
		t.Errorf("pid file = %q, want one under %s", script.PIDFile, guestExecDir)
	}
	if !strings.Contains(script.Text, shellQuote(script.PIDFile)) {
		t.Errorf("payload never records its session leader in %s:\n%s", script.PIDFile, script.Text)
	}
	// The caller's command line is the last thing in the payload, and the
	// payload is what the new session runs.
	payload, _, ok := strings.Cut(script.Text, "\nif command -v setsid")
	if !ok {
		t.Fatalf("script lost its setsid guard:\n%s", script.Text)
	}
	if !strings.HasSuffix(strings.TrimSpace(payload), `uv sync`+"\n'") {
		t.Errorf("command must be last in the payload:\n%s", payload)
	}
}

// Two execs must never share a pid file: cancelling one would then reap the
// other's process tree.
func TestBuildScriptPIDFilesAreUnique(t *testing.T) {
	cmd := sandbox.Command{Shell: "sleep 1"}
	a := buildScript(sandbox.Spec{}, cmd, "/app")
	b := buildScript(sandbox.Spec{}, cmd, "/app")
	if a.PIDFile == b.PIDFile {
		t.Errorf("two execs got the same pid file %q", a.PIDFile)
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
