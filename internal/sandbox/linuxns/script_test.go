package linuxns

import (
	"slices"
	"strings"
	"testing"

	"runanywhere/internal/sandbox"
)

func TestBuildScriptRunsFromTheWorkspaceWithExpandableEnv(t *testing.T) {
	spec := sandbox.Spec{
		ExpandEnv: map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/.runanywhere/venv"},
	}
	got := buildScript(spec, sandbox.Command{Shell: "python3 -c 'print(40+2)'"})

	for _, want := range []string{
		"cd '/app' || exit 97",
		`export "UV_PROJECT_ENVIRONMENT=$HOME/.runanywhere/venv"`,
		"python3 -c 'print(40+2)'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("script is missing %q:\n%s", want, got)
		}
	}
}

// Secret values are handed to the process, never written into a command
// line — not the host's argv and not the sandbox's. A test that only checked
// the environment would miss the regression that matters here, so this one
// checks the script text is clean as well.
func TestSecretsNeverReachTheScript(t *testing.T) {
	spec := sandbox.Spec{Env: map[string]string{"ANTHROPIC_API_KEY": "sk-ant-secret-value"}}
	cmd := sandbox.Command{Shell: "env | grep -c ANTHROPIC"}

	script := buildScript(spec, cmd)
	if strings.Contains(script, "sk-ant-secret-value") {
		t.Fatalf("a secret value reached the command line:\n%s", script)
	}
	env := execEnv(spec, cmd, proxyEnv{})
	if !slices.Contains(env, "ANTHROPIC_API_KEY=sk-ant-secret-value") {
		t.Errorf("the secret did not reach the process environment: %v", env)
	}
}

// A key set both ways must resolve one way only, and it has to be the
// session's literal value: a runtime's default quietly overriding what a
// human approved for the session is the wrong direction to fail in.
func TestLiteralEnvShadowsTheExpandableForm(t *testing.T) {
	spec := sandbox.Spec{
		ExpandEnv: map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/.runanywhere/venv"},
		Env:       map[string]string{"UV_PROJECT_ENVIRONMENT": "/app/.venv"},
	}
	script := buildScript(spec, sandbox.Command{Shell: "true"})
	if strings.Contains(script, "UV_PROJECT_ENVIRONMENT") {
		t.Errorf("the shadowed expandable form was exported anyway:\n%s", script)
	}
	env := execEnv(spec, sandbox.Command{Shell: "true"}, proxyEnv{})
	if !slices.Contains(env, "UV_PROJECT_ENVIRONMENT=/app/.venv") {
		t.Errorf("literal value missing from the environment: %v", env)
	}
}

func TestExecEnvPointsClientsAtTheSandboxProxies(t *testing.T) {
	env := execEnv(sandbox.Spec{}, sandbox.Command{}, proxyEnv{HTTPPort: 3128, SOCKSPort: 1080})
	for _, want := range []string{
		"http_proxy=http://127.0.0.1:3128",
		"HTTPS_PROXY=http://127.0.0.1:3128",
		"all_proxy=socks5h://127.0.0.1:1080",
		"HOME=/root",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("environment is missing %q: %v", want, env)
		}
	}
}

// With no proxy running there is nothing to point at, and a variable
// pointing at a closed port is worse than none: it turns "no network" into a
// connection error nobody can interpret.
func TestExecEnvHasNoProxyVarsWithoutAProxy(t *testing.T) {
	for _, kv := range execEnv(sandbox.Spec{}, sandbox.Command{}, proxyEnv{}) {
		if strings.Contains(strings.ToLower(kv), "proxy") {
			t.Errorf("proxy variable %q set with no proxy listening", kv)
		}
	}
}

func TestCommandEnvOverlaysSpecEnv(t *testing.T) {
	spec := sandbox.Spec{Env: map[string]string{"TOKEN": "base"}}
	env := execEnv(spec, sandbox.Command{ExtraEnv: map[string]string{"TOKEN": "per-command"}}, proxyEnv{})
	if !slices.Contains(env, "TOKEN=per-command") {
		t.Errorf("per-command env did not win: %v", env)
	}
}
