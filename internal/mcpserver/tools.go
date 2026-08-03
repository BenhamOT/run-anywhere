package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"runanywhere/internal/capability"
	"runanywhere/internal/fetch"
	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
	"runanywhere/internal/toolchain"
)

// specArgs is the session policy as MCP tool input; it deliberately
// mirrors the `sandbox start` flags one-to-one.
type specArgs struct {
	Name            string            `json:"name"`
	RepoDir         string            `json:"repo_dir"`
	Runtime         string            `json:"runtime"`
	Packages        []string          `json:"packages"`
	AllowHosts      []string          `json:"allow_hosts"`
	AllowRegistries bool              `json:"allow_registries"`
	Capabilities    []string          `json:"capabilities"`
	Persist         bool              `json:"persist"`
	ForwardPorts    []int             `json:"forward_ports"`
	Secrets         []string          `json:"secrets"`
	SetEnv          map[string]string `json:"set_env"`
	IdleSeconds     int               `json:"idle_seconds"`
	MaxAgeSeconds   int               `json:"max_age_seconds"`
}

func (a *specArgs) spec(ctx context.Context) (session.Spec, error) {
	if a.Name == "" {
		a.Name = "work"
	}
	abs := ""
	if a.RepoDir != "" {
		var err error
		if abs, err = resolveRepo(ctx, a.RepoDir); err != nil {
			return session.Spec{}, err
		}
	}
	spec := session.Spec{
		Name:            a.Name,
		RepoDir:         abs,
		Runtime:         a.Runtime,
		Packages:        a.Packages,
		AllowHosts:      a.AllowHosts,
		AllowRegistries: a.AllowRegistries,
		Capabilities:    a.Capabilities,
		Persist:         a.Persist,
		ForwardPorts:    a.ForwardPorts,
		SecretNames:     a.Secrets,
		SetEnv:          a.SetEnv,
		IdleSeconds:     a.IdleSeconds,
		MaxAgeSeconds:   a.MaxAgeSeconds,
	}
	return spec, spec.Validate()
}

// resolveRepo turns the repo_dir argument into a local dir: a directory
// path is used in place; an explicit github.com reference is fetched
// (tarball, no git) into the local source cache. The resolved dir is
// what the spec records and what approval binds to.
func resolveRepo(ctx context.Context, target string) (string, error) {
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		return filepath.Abs(target)
	}
	// Only an explicit github.com reference is treated as a URL — a
	// mistyped local path must not turn into a network fetch.
	if !strings.Contains(target, "github.com") {
		return "", fmt.Errorf("repo_dir %q is not a local directory — pass a checkout or a github.com URL (omit repo_dir for a scratch workspace)", target)
	}
	src, err := fetch.ParseSource(target)
	if err != nil {
		return "", err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "runanywhere", "src", src.Owner+"-"+src.Repo)
	if err := fetch.Download(ctx, src, dir); err != nil {
		return "", err
	}
	return dir, nil
}

var specProperties = map[string]any{
	"name": map[string]any{
		"type":        "string",
		"description": "Session name (lowercase letters, digits, hyphens). Default \"work\".",
	},
	"repo_dir": map[string]any{
		"type":        "string",
		"description": "Absolute path of a local checkout to mount read-write at /app, or a github.com URL to fetch into a local cache first. Omit for a private scratch workspace that lives and dies with the session.",
	},
	"runtime": map[string]any{
		"type":        "string",
		"description": "Toolchain provisioned in the guest before any command runs: python3, python+uv, node, go, rust, ruby, or bash. Grants no capability; omit for none.",
	},
	"packages": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Packages to install with the runtime's package manager (pip, npm, gem) when the session starts, e.g. [\"requests\", \"numpy==2.1\"]. This is how you propose dependencies: the list appears on the approval summary and in the digest.",
	},
	"allow_hosts": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Egress allowlist: bare hostnames, e.g. [\"api.anthropic.com\"]. No scheme, port, or path. Everything else is denied.",
	},
	"allow_registries": map[string]any{
		"type":        "boolean",
		"description": "Let the session reach its runtime's package registries (pypi, npmjs, rubygems) at any time, so packages can be installed mid-session rather than only at start. The deny-by-default firewall stays on and the exact hosts appear on the approval summary. Prefer declaring `packages` up front; ask for this only when the work genuinely needs to install as it goes.",
	},
	"capabilities": map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": "Named agent capabilities to grant an agent running INSIDE the sandbox — each a scoped egress allowlist plus the secret names its connector reads (e.g. read Gmail and draft replies). Rides the approval summary and digest. Available: " + strings.Join(capability.Names(), ", ") + ".",
	},
	"persist": map[string]any{
		"type":        "boolean",
		"description": "Keep this environment's disk when it stops, so sandbox_resume re-attaches to the same box — for a long-lived agent environment, not for one-off code. Everything it installs or writes stays on the operator's machine until sandbox_destroy, so it rides the approval summary and digest, and the disk is bound to that digest: the same policy can resume it, a different one cannot.",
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
	"max_age_seconds": map[string]any{
		"type":        "integer",
		"description": "Hard lifetime cap in seconds, reached active or not. 0 = no cap.",
	},
}

func schema(required []string, props map[string]any) map[string]any {
	if required == nil {
		// Always an array on the wire: a JSON null here fails schema
		// validation in some MCP clients (Claude Code rejects the whole
		// tools/list on it).
		required = []string{}
	}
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

// sessionTools wires the session surface — approval, lifecycle, exec,
// file transfer — to the real session implementation.
func sessionTools() []tool {
	root := func() (string, error) { return session.DefaultRoot() }

	return []tool{
		{
			name: "preflight",
			description: "Compute the isolation policy for a new sandbox session WITHOUT starting anything. " +
				"Returns a human-readable summary and an approval digest. You MUST show the summary to the human verbatim " +
				"and get their explicit approval before calling sandbox_start with the digest. Never invent or reuse a digest " +
				"the human has not seen the summary for. Exception: a zero-grant policy (no repo_dir, no network, no " +
				"registries, no packages, no secrets, no capabilities, no forwarded ports) needs no approval — the result says so.",
			schema: schema(nil, specProperties),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a specArgs
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				spec, err := a.spec(ctx)
				if err != nil {
					return "", err
				}
				if spec.ZeroGrant() {
					return fmt.Sprintf("%s\nThis policy is zero-grant — no network, no secrets, no host access — so there is nothing to approve. Call sandbox_start with the same arguments; no digest needed.",
						spec.Render()), nil
				}
				return fmt.Sprintf("%s\nApproval digest: %s\n\nShow the summary above to the human unedited. Once they explicitly approve, call sandbox_start with the same arguments plus approved=%q.",
					spec.Render(), spec.Digest(), spec.Digest()), nil
			},
		},
		{
			name: "sandbox_start",
			description: "Boot a sandbox session (a local isolated environment with the declared policy: a VM on macOS, a rootless container on Linux). Any policy that grants something — " +
				"a repo dir, network, registries, packages, secrets, capabilities, forwarded ports — requires the digest from preflight after the " +
				"human approved the summary, and refuses to start if the policy changed. A zero-grant policy starts without " +
				"a digest. Booting takes ~1–2 minutes (longer on first use while the guest image downloads).",
			schema: schema(nil, merge(specProperties, map[string]any{
				"approved": map[string]any{"type": "string", "description": "Digest from preflight that the human approved. Required unless the policy is zero-grant."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					specArgs
					Approved string `json:"approved"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				spec, err := a.spec(ctx)
				if err != nil {
					return "", err
				}
				switch {
				case a.Approved != "":
					if a.Approved != spec.Digest() {
						return "", fmt.Errorf("approved digest does not match this policy (got %s, policy is %s) — run preflight again and have the human approve the current summary", a.Approved, spec.Digest())
					}
				case !spec.ZeroGrant():
					return "", fmt.Errorf("this policy grants capabilities, so it needs human approval: call preflight, show the summary to the human, and pass the digest as approved")
				}
				secretValues, err := session.ResolveSecrets(secrets.NewStore(), spec.AppID(), spec.EffectiveSecretNames())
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
			description: "Run one shell command inside a running session (working dir /app, the mounted repo) and wait for it " +
				"to finish. Output and exit code come back in the result. The session's approved network policy applies; it " +
				"cannot be widened here. Each exec is a fresh shell — exports do not persist between calls. " +
				"For anything meant to KEEP running — a dev server, a worker — use start_process instead of `nohup … &` here: " +
				"a managed process gets a name, its own log, a status and a stop, stays out of this command queue, and keeps " +
				"the session from idling out while it runs.",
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
			name: "install_packages",
			description: "Install packages into a running session with its runtime's package manager (pip, npm, gem). " +
				"Only works in sessions the human approved with allow_registries — that grant already covers installs. " +
				"For any other session, propose the packages up front instead: preflight with the packages field, " +
				"have the human approve, and start a new session.",
			schema: schema([]string{"name", "packages"}, merge(nameProp(), map[string]any{
				"packages": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Package names, optionally pinned (e.g. requests==2.32.3, lodash@4).",
				},
				"timeout_seconds": map[string]any{
					"type":        "integer",
					"description": "Kill the install after this long. Default 600.",
				},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name           string   `json:"name"`
					Packages       []string `json:"packages"`
					TimeoutSeconds int      `json:"timeout_seconds"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				if a.TimeoutSeconds <= 0 {
					a.TimeoutSeconds = 600
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				installCtx, cancel := context.WithTimeout(ctx, time.Duration(a.TimeoutSeconds)*time.Second)
				defer cancel()
				var out tailBuffer
				code, err := session.Install(installCtx, r, a.Name, a.Packages, &out, &out)
				if installCtx.Err() == context.DeadlineExceeded {
					return "", fmt.Errorf("install timed out after %ds and was killed; partial output:\n%s", a.TimeoutSeconds, out.String())
				}
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s\n(exit code %d)", out.String(), code), nil
			},
		},
		{
			name: "start_process",
			description: "Start a long-running process inside a session — a dev server, a worker, anything meant to keep " +
				"running after the call returns. This is the right tool for \"start the server, then curl it\": the process " +
				"gets a name, its own log (process_logs), a status (list_processes) and an off switch (stop_process), it runs " +
				"outside the session's command queue so sandbox_exec still works while it is up, and the session will not idle " +
				"out while it runs. Returns once the process has proved it stayed up; if it exited immediately you get its log " +
				"back instead. Grants nothing: it runs under the policy the human already approved, exactly like sandbox_exec. " +
				"Call it with no command to start a process this session already knows by name.",
			schema: schema([]string{"name", "process"}, merge(nameProp(), map[string]any{
				"process": map[string]any{"type": "string", "description": "Name for the process (lowercase letters, digits, hyphens), e.g. \"web\"."},
				"command": map[string]any{"type": "string", "description": "Shell command line to run, e.g. \"uv run uvicorn app.server:app --host 0.0.0.0 --port 8000\". Omit to restart a process this session already recorded."},
				"ready_port": map[string]any{
					"type":        "integer",
					"description": "Guest port the process should end up listening on, e.g. 8000. When set, this tool waits for the port before reporting success, so a curl right after it does not race the server's bind. Highly recommended for servers.",
				},
				"autostart": map[string]any{
					"type": "boolean",
					"description": "Start this process again on every boot of a persist=true environment, so sandbox_resume brings the work back and not just the box. " +
						"Ask the human before setting it: it means this command runs unattended every time the environment comes up. " +
						"Omit it when restarting a process this session already recorded and its existing setting is kept; pass false to switch it off.",
				},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name      string `json:"name"`
					Process   string `json:"process"`
					Command   string `json:"command"`
					ReadyPort int    `json:"ready_port"`
					// A pointer so an absent field stays absent: a model
					// restarting a crashed process by name sends no
					// autostart, and that must not read as "turn it off".
					Autostart *bool `json:"autostart"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				statuses, err := session.StartProcess(ctx, r, a.Name, a.Process, a.Command, a.Autostart, a.ReadyPort)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("Process %q is running in session %q.\n%s\nRead its output with process_logs; stop it with stop_process.",
					a.Process, a.Name, renderProcesses(statuses)), nil
			},
		},
		{
			name: "stop_process",
			description: "Stop a managed process. The record survives, so list_processes still shows it and start_process can " +
				"bring it back by name — and a process stopped this way stays stopped when the environment is resumed, even if " +
				"it was marked autostart.",
			schema: schema([]string{"name", "process"}, merge(nameProp(), map[string]any{
				"process": map[string]any{"type": "string", "description": "Process name."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name    string `json:"name"`
					Process string `json:"process"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				statuses, err := session.StopProcess(ctx, r, a.Name, a.Process)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("Process %q stopped.\n%s", a.Process, renderProcesses(statuses)), nil
			},
		},
		{
			name: "list_processes",
			description: "List a session's managed processes with their live state: running, stopped (on purpose) or exited " +
				"(it went down on its own — check process_logs). The state is probed from inside the guest, not remembered, so " +
				"it is true right now. Answers \"is it running?\" without spending a command on pgrep.",
			schema: schema([]string{"name"}, nameProp()),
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
				statuses, err := session.ListProcesses(ctx, r, a.Name)
				if err != nil {
					return "", err
				}
				if len(statuses) == 0 {
					return fmt.Sprintf("No managed processes in session %q.", a.Name), nil
				}
				return renderProcesses(statuses), nil
			},
		},
		{
			name: "process_logs",
			description: "Read the tail of one managed process's own log — its stdout and stderr, and nothing else. " +
				"This is what sandbox_logs cannot give you: that is the daemon's transcript, with boot progress and every " +
				"command interleaved. Use it when a process exited or is not behaving.",
			schema: schema([]string{"name", "process"}, merge(nameProp(), map[string]any{
				"process": map[string]any{"type": "string", "description": "Process name."},
				"lines":   map[string]any{"type": "integer", "description": "Trailing lines to return. Default 200."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name    string `json:"name"`
					Process string `json:"process"`
					Lines   int    `json:"lines"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				return session.ProcessLogs(ctx, r, a.Name, a.Process, a.Lines)
			},
		},
		{
			name:        "sandbox_logs",
			description: "Read the tail of a session's log: boot progress plus every command transcript. For one process's own output, use process_logs.",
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
			name: "sandbox_stop",
			description: "Stop a session: tear its sandbox down and remove its state. Also cleans up sessions whose daemon died. " +
				"A session started with persist=true is parked instead of removed — its disk is kept for sandbox_resume, " +
				"and only sandbox_destroy deletes it.",
			schema: schema([]string{"name"}, nameProp()),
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
				st, loadErr := session.LoadState(r, a.Name)
				if err := session.Stop(ctx, r, a.Name); err != nil {
					return "", err
				}
				if loadErr == nil && st.Spec.Persist {
					return fmt.Sprintf("Environment %q stopped; its disk is kept. Call sandbox_resume to bring it back, or sandbox_destroy to delete it.", a.Name), nil
				}
				return fmt.Sprintf("Session %q stopped.", a.Name), nil
			},
		},
		{
			name: "sandbox_pause",
			description: "Suspend a running session's guest: nothing runs inside until sandbox_resume, and nothing is lost. " +
				"Cheaper to bring back than a stop and a fresh boot. Waits for any command already running to finish.",
			schema: schema([]string{"name"}, nameProp()),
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
				if _, err := session.Pause(r, a.Name); err != nil {
					return "", err
				}
				return fmt.Sprintf("Session %q paused. Call sandbox_resume before the next exec.", a.Name), nil
			},
		},
		{
			name: "sandbox_resume",
			description: "Make a parked session usable again: a paused guest is restarted, and a stopped persist=true " +
				"environment boots and re-attaches to its own disk with everything it had installed. Takes no policy " +
				"arguments — it re-uses what the human already approved for that environment, so it needs no new digest.",
			schema: schema([]string{"name"}, nameProp()),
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
				var progress bytes.Buffer
				st, err := session.Resume(ctx, session.ResumeOptions{
					Root: r, Name: a.Name, Store: secrets.NewStore(), Progress: &progress,
				})
				if err != nil {
					return "", err
				}
				out, _ := json.MarshalIndent(st, "", "  ")
				return fmt.Sprintf("Session %q is ready.\n%s", a.Name, out), nil
			},
		},
		{
			name: "sandbox_destroy",
			description: "Delete a persistent environment for good: stop it if it is running, then remove its guest disk, " +
				"its workspace and its name. Irreversible — everything the environment had installed or written is gone. " +
				"Use this when the human is done with it, or when a new policy needs the same name.",
			schema: schema([]string{"name"}, nameProp()),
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
				if err := session.Destroy(ctx, r, a.Name); err != nil {
					return "", err
				}
				return fmt.Sprintf("Environment %q destroyed — its disk and workspace are gone.", a.Name), nil
			},
		},
		{
			name: "sandbox_write_file",
			description: "Write a file into a running session's workspace (the directory mounted at /app in the sandbox). " +
				"Path is workspace-relative; parent directories are created. Content is UTF-8 text, or base64 with " +
				"encoding=\"base64\". Max 8 MB per transfer.",
			schema: schema([]string{"name", "path", "content"}, merge(nameProp(), map[string]any{
				"path":     map[string]any{"type": "string", "description": "Workspace-relative destination path."},
				"content":  map[string]any{"type": "string", "description": "File content."},
				"encoding": map[string]any{"type": "string", "enum": []string{"utf8", "base64"}, "description": "How content is encoded. Default utf8."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name     string `json:"name"`
					Path     string `json:"path"`
					Content  string `json:"content"`
					Encoding string `json:"encoding"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				data := []byte(a.Content)
				if a.Encoding == "base64" {
					var err error
					if data, err = base64.StdEncoding.DecodeString(a.Content); err != nil {
						return "", fmt.Errorf("content is not valid base64: %w", err)
					}
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				if err := session.WriteFile(r, a.Name, a.Path, data); err != nil {
					return "", err
				}
				return fmt.Sprintf("Wrote %d bytes to %s (guest: %s).", len(data), a.Path, path.Join(session.GuestAppDir, a.Path)), nil
			},
		},
		{
			name: "sandbox_read_file",
			description: "Read a file from a running session's workspace (the directory mounted at /app in the sandbox). " +
				"Text comes back verbatim; binary content comes back base64-encoded and marked as such. Max 8 MB.",
			schema: schema([]string{"name", "path"}, merge(nameProp(), map[string]any{
				"path": map[string]any{"type": "string", "description": "Workspace-relative path to read."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name string `json:"name"`
					Path string `json:"path"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				b, err := session.ReadFile(r, a.Name, a.Path)
				if err != nil {
					return "", err
				}
				if !utf8.Valid(b) {
					return "[binary content, base64-encoded]\n" + base64.StdEncoding.EncodeToString(b), nil
				}
				return string(b), nil
			},
		},
		{
			name: "sandbox_list_files",
			description: "List one directory of a running session's workspace (default: the workspace root, mounted at /app). " +
				"Non-recursive; call again on subdirectories to walk.",
			schema: schema([]string{"name"}, merge(nameProp(), map[string]any{
				"path": map[string]any{"type": "string", "description": "Workspace-relative directory. Omit for the root."},
			})),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Name string `json:"name"`
					Path string `json:"path"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				files, err := session.ListFiles(r, a.Name, a.Path)
				if err != nil {
					return "", err
				}
				if len(files) == 0 {
					return "(empty directory)", nil
				}
				out, err := json.MarshalIndent(files, "", "  ")
				return string(out), err
			},
		},
		{
			name: "execute_code",
			description: "Run a code snippet in an isolated local sandbox: no network, no secrets, no host filesystem access — " +
				"a zero-grant sandbox session, so no human approval is needed. The first call boots the session " +
				"(up to ~2 minutes; longer if the guest image must download); later calls reuse it until it idles out. " +
				"Output is the last 64 KB; have the code write bigger results to files and fetch them with " +
				"sandbox_read_file (the session is named exec-<runtime>). For repo work or anything needing network, " +
				"use preflight/sandbox_start instead.",
			schema: schema([]string{"code"}, map[string]any{
				"code":    map[string]any{"type": "string", "description": "The code to run."},
				"runtime": map[string]any{"type": "string", "description": "python3 (default), python+uv, node, go, rust, ruby, or bash."},
				"timeout_seconds": map[string]any{
					"type":        "integer",
					"description": "Kill the snippet after this long. Default 300.",
				},
			}),
			call: func(ctx context.Context, args json.RawMessage) (string, error) {
				var a struct {
					Code           string `json:"code"`
					Runtime        string `json:"runtime"`
					TimeoutSeconds int    `json:"timeout_seconds"`
				}
				if err := json.Unmarshal(args, &a); err != nil {
					return "", err
				}
				if a.Runtime == "" {
					a.Runtime = "python3"
				}
				if a.TimeoutSeconds <= 0 {
					a.TimeoutSeconds = 300
				}
				r, err := root()
				if err != nil {
					return "", err
				}
				return executeCode(ctx, r, a.Runtime, a.Code, time.Duration(a.TimeoutSeconds)*time.Second)
			},
		},
	}
}

// executeCode is the composed interpreter shape: reuse (or boot) the
// zero-grant session for the runtime, write the snippet into its
// workspace, exec it, and return the output. Zero-grant is what makes
// the auto-start legitimate — the session can reach no network, no
// secrets, and no host state beyond a folder RunAnywhere created.
func executeCode(ctx context.Context, root, runtimeName, code string, timeout time.Duration) (string, error) {
	rt, err := toolchain.Lookup(runtimeName)
	if err != nil {
		return "", err
	}
	if rt.RunFile("x") == "" {
		return "", fmt.Errorf("runtime %q cannot run one-shot snippets", rt.Name)
	}
	name := "exec-" + sanitizeName(rt.Name)

	if st, err := session.Ping(root, name); err == nil {
		// A session already holds this name. execute_code's safety story —
		// and the reason it needs no human approval — is that it only ever
		// runs in a zero-grant session (no network, no secrets, no host
		// access). If something else claimed exec-<runtime> with a granting
		// policy, reusing it would run this model-authored code under that
		// grant, unapproved. Refuse rather than silently inherit it.
		if !st.Spec.ZeroGrant() {
			return "", fmt.Errorf("a session named %q already exists but is not zero-grant — execute_code only runs in a no-network/no-secrets/no-host sandbox and will not reuse a granted session; stop it with sandbox_stop %q, or run this code through preflight + sandbox_start instead", name, name)
		}
	} else {
		spec := session.Spec{Name: name, Runtime: rt.Name}
		if !spec.ZeroGrant() {
			// Defensive: executeCode must never boot anything a human
			// would have needed to approve.
			return "", fmt.Errorf("internal error: execute_code produced a non-zero-grant spec")
		}
		var progress bytes.Buffer
		if _, err := session.Start(ctx, session.StartOptions{Root: root, Spec: spec, Progress: &progress}); err != nil {
			return "", fmt.Errorf("starting the %s session: %w", name, err)
		}
	}

	// One reused, hidden filename, overwritten each call — not a unique name
	// per snippet. execute_code calls to a given session are serialized (the
	// MCP server dispatches sequentially and the daemon serializes execs), so
	// there is no race, and a fresh name every call would pile up files for
	// the whole life of a long-running exec-<runtime> session.
	file := ".snippet" + rt.FileExt
	if err := session.WriteFile(root, name, file, []byte(code)); err != nil {
		return "", err
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out tailBuffer
	exit, err := session.Exec(execCtx, root, name, rt.RunFile(path.Join(session.GuestAppDir, file)), &out, &out)
	if execCtx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("snippet timed out after %s and was killed; partial output:\n%s", timeout, out.String())
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s\n(exit code %d)", out.String(), exit), nil
}

// renderProcesses formats a process list for a tool result: what it is, what
// it is doing right now, and where to read its output.
func renderProcesses(statuses []session.ProcessStatus) string {
	var b strings.Builder
	for _, p := range statuses {
		fmt.Fprintf(&b, "%s\t%s\t%s\n", p.Name, p.State, p.Command)
		fmt.Fprintf(&b, "\tlog: %s", p.LogPath)
		if p.Autostart {
			b.WriteString("\tautostart: on every boot")
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// sanitizeName maps a runtime name onto the session-name alphabet
// (lowercase letters, digits, hyphens): "python+uv" → "python-uv".
func sanitizeName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		default:
			return '-'
		}
	}, strings.ToLower(s))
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
