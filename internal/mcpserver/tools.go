package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
)

// specArgs is the session policy as MCP tool input; it deliberately
// mirrors the `sandbox start` flags one-to-one.
type specArgs struct {
	Name            string            `json:"name"`
	RepoDir         string            `json:"repo_dir"`
	AllowHosts      []string          `json:"allow_hosts"`
	AllowRegistries bool              `json:"allow_registries"`
	ForwardPorts    []int             `json:"forward_ports"`
	Secrets         []string          `json:"secrets"`
	SetEnv          map[string]string `json:"set_env"`
	IdleSeconds     int               `json:"idle_seconds"`
}

func (a *specArgs) spec() (session.Spec, error) {
	if a.Name == "" {
		a.Name = "work"
	}
	abs, err := filepath.Abs(a.RepoDir)
	if err != nil {
		return session.Spec{}, err
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return session.Spec{}, fmt.Errorf("repo_dir %q is not a local directory — sessions run on a local checkout", a.RepoDir)
	}
	spec := session.Spec{
		Name:            a.Name,
		RepoDir:         abs,
		AllowHosts:      a.AllowHosts,
		AllowRegistries: a.AllowRegistries,
		ForwardPorts:    a.ForwardPorts,
		SecretNames:     a.Secrets,
		SetEnv:          a.SetEnv,
		IdleSeconds:     a.IdleSeconds,
	}
	return spec, spec.Validate()
}

var specProperties = map[string]any{
	"name": map[string]any{
		"type":        "string",
		"description": "Session name (lowercase letters, digits, hyphens). Default \"work\".",
	},
	"repo_dir": map[string]any{
		"type":        "string",
		"description": "Absolute path of the local checkout to mount read-write at /app.",
	},
	"allow_hosts": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Egress allowlist (hostnames). Everything else is denied.",
	},
	"allow_registries": map[string]any{
		"type":        "boolean",
		"description": "Allow package-registry egress for the whole session so installs work. State this clearly when asking the human for approval.",
	},
	"forward_ports": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "integer"},
		"description": "Guest ports to forward to localhost.",
	},
	"secrets": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Secret names to inject as env vars, resolved from the OS keychain or the server's environment. Values never appear in tool traffic.",
	},
	"set_env": map[string]any{
		"type":        "object",
		"description": "Extra env vars for every command, $-expanded in the guest (e.g. UV_PROJECT_ENVIRONMENT=$HOME/venv). Never put secret values here.",
	},
	"idle_seconds": map[string]any{
		"type":        "integer",
		"description": "Idle shutdown timeout in seconds. 0 = default (30 min), negative = never.",
	},
}

func schema(required []string, props map[string]any) map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": props,
		"required":   required,
	}
}

func nameProp() map[string]any {
	return map[string]any{
		"name": map[string]any{"type": "string", "description": "Session name."},
	}
}

// sessionTools wires the six tools to the real session implementation.
func sessionTools() []tool {
	root := func() (string, error) { return session.DefaultRoot() }

	return []tool{
		{
			name: "preflight",
			description: "Compute the isolation policy for a new sandbox session WITHOUT starting anything. " +
				"Returns a human-readable summary and an approval digest. You MUST show the summary to the human verbatim " +
				"and get their explicit approval before calling sandbox_start with the digest. Never invent or reuse a digest " +
				"the human has not seen the summary for.",
			schema: schema([]string{"repo_dir"}, specProperties),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a specArgs
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				spec, err := a.spec()
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s\nApproval digest: %s\n\nShow the summary above to the human unedited. Once they explicitly approve, call sandbox_start with the same arguments plus approved=%q.",
					spec.Render(), spec.Digest(), spec.Digest()), nil
			},
		},
		{
			name: "sandbox_start",
			description: "Boot an approved sandbox session (a local VM with the declared policy). Requires the digest from " +
				"preflight after the human approved the summary; refuses to start if the policy changed. Booting takes ~1–2 " +
				"minutes (longer on first use while the guest image downloads).",
			schema: schema([]string{"repo_dir", "approved"}, merge(specProperties, map[string]any{
				"approved": map[string]any{"type": "string", "description": "Digest from preflight that the human approved."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					specArgs
					Approved string `json:"approved"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				spec, err := a.spec()
				if err != nil {
					return "", err
				}
				if a.Approved != spec.Digest() {
					return "", fmt.Errorf("approved digest does not match this policy (got %s, policy is %s) — run preflight again and have the human approve the current summary", a.Approved, spec.Digest())
				}
				secretValues, err := session.ResolveSecrets(secrets.NewStore(), session.LocalAppID(spec.RepoDir), spec.SecretNames)
				if err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				var progress bytes.Buffer
				st, err := session.Start(ctx, session.StartOptions{
					Root: r, Spec: spec, SecretValues: secretValues, Progress: &progress,
				})
				if err != nil {
					return "", err
				}
				out, _ := json.MarshalIndent(st, "", "  ")
				return fmt.Sprintf("Session %q is ready.\n%s\n\nUse sandbox_exec to run commands; sandbox_stop when done.", spec.Name, out), nil
			},
		},
		{
			name: "sandbox_exec",
			description: "Run one shell command inside a running session (working dir /app, the mounted repo). Output and " +
				"exit code come back in the result. The session's approved network policy applies; it cannot be widened here. " +
				"Each exec is a fresh shell — exports do not persist between calls.",
			schema: schema([]string{"name", "command"}, merge(nameProp(), map[string]any{
				"command": map[string]any{"type": "string", "description": "Shell command line to run."},
				"timeout_seconds": map[string]any{
					"type":        "integer",
					"description": "Kill the command after this long. Default 300.",
				},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name           string `json:"name"`
					Command        string `json:"command"`
					TimeoutSeconds int    `json:"timeout_seconds"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				if a.TimeoutSeconds <= 0 {
					a.TimeoutSeconds = 300
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				execCtx, cancel := context.WithTimeout(ctx, time.Duration(a.TimeoutSeconds)*time.Second)
				defer cancel()
				var out tailBuffer
				code, err := session.Exec(execCtx, r, a.Name, a.Command, &out, &out)
				if execCtx.Err() == context.DeadlineExceeded {
					return "", fmt.Errorf("command timed out after %ds and was killed; partial output:\n%s", a.TimeoutSeconds, out.String())
				}
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s\n(exit code %d)", out.String(), code), nil
			},
		},
		{
			name:        "sandbox_logs",
			description: "Read the tail of a session's log: boot progress plus every command transcript.",
			schema: schema([]string{"name"}, merge(nameProp(), map[string]any{
				"lines": map[string]any{"type": "integer", "description": "Trailing lines to return. Default 200; 0 = all."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name  string `json:"name"`
					Lines *int   `json:"lines"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				n := 200
				if a.Lines != nil {
					n = *a.Lines
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				return session.Logs(r, a.Name, n)
			},
		},
		{
			name:        "sandbox_list",
			description: "List sandbox sessions on this machine: name, liveness, repo dir, forwarded ports.",
			schema:      schema(nil, map[string]any{}),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				r, err := root()
				if err != nil {
					return "", err
				}
				infos, err := session.List(r)
				if err != nil {
					return "", err
				}
				if len(infos) == 0 {
					return "No sandbox sessions.", nil
				}
				out, err := json.MarshalIndent(infos, "", "  ")
				return string(out), err
			},
		},
		{
			name:        "sandbox_stop",
			description: "Stop a session: tear its VM down and remove its state. Also cleans up sessions whose daemon died.",
			schema:      schema([]string{"name"}, nameProp()),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				if err := session.Stop(ctx, r, a.Name); err != nil {
					return "", err
				}
				return fmt.Sprintf("Session %q stopped.", a.Name), nil
			},
		},
	}
}

func merge(base, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// tailBuffer keeps the last chunk of output so a chatty build can't blow
// up an MCP result; the full transcript is always in sandbox_logs.
type tailBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

const tailLimit = 64 * 1024

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf.Write(p)
	if t.buf.Len() > tailLimit {
		b := t.buf.Bytes()
		trimmed := make([]byte, tailLimit)
		copy(trimmed, b[len(b)-tailLimit:])
		t.buf.Reset()
		t.buf.Write(trimmed)
		t.truncated = true
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	if t.truncated {
		return "[…output truncated; full transcript in sandbox_logs…]\n" + strings.TrimLeft(t.buf.String(), "\n")
	}
	return t.buf.String()
}
