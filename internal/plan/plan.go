// Package plan turns a validated manifest into a deterministic execution
// plan: exactly what will run, with what network policy, mounts, and env.
// No LLM is involved on this path; the plan is also what the pre-flight
// approval screen shows the user.
package plan

import (
	"fmt"
	"net/url"
	"strconv"

	"runanywhere/internal/manifest"
	"runanywhere/internal/sandbox"
	"runanywhere/internal/toolchain"
)

// Plan is everything the orchestrator needs to build, run, and expose an app.
// The JSON tags are a public API — `runanywhere plan --json` emits this
// struct for agents to consume — so rename them with care.
type Plan struct {
	AppName string           `json:"app_name"`
	Runtime manifest.Runtime `json:"runtime"`

	// ToolchainSteps bootstrap the language toolchain inside a fresh
	// sandbox (e.g. install uv), before InstallSteps, with registry
	// network access. Derived deterministically from the runtime entry.
	ToolchainSteps []string `json:"toolchain_steps,omitempty"`
	// ToolchainEnv is set for every command in the sandbox. Used to
	// keep toolchain state (venvs, caches) on the guest's own disk
	// instead of the shared repo mount, where heavy small-file IO is
	// slow and has proven flaky under Apple's virtio-fs.
	ToolchainEnv map[string]string `json:"toolchain_env,omitempty"`
	// InstallSteps run with registry network access, in order.
	InstallSteps []string `json:"install_steps,omitempty"`
	// RunCommands run with the runtime network policy; the last one is
	// the foreground server.
	RunCommands []string `json:"run_commands"`

	Secrets  []manifest.Secret     `json:"secrets,omitempty"`
	DataDirs []string              `json:"data_dirs,omitempty"`
	Network  sandbox.NetworkPolicy `json:"network"`

	// OpenURL is opened in the user's browser once Port is reachable.
	OpenURL string `json:"open_url"`
	// Port is the guest port the app serves on, extracted from OpenURL.
	Port int `json:"port"`
}

// Build derives a Plan from a manifest. The manifest must already be
// validated; Build only fails on conditions validation can't see.
func Build(m *manifest.Manifest) (*Plan, error) {
	port, err := portFromURL(m.OpenURL)
	if err != nil {
		return nil, err
	}
	rt, err := runtimeFor(m.Runtime)
	if err != nil {
		return nil, err
	}
	return &Plan{
		AppName:        m.Name,
		Runtime:        m.Runtime,
		ToolchainSteps: rt.Setup,
		ToolchainEnv:   rt.Env,
		InstallSteps:   m.Install,
		RunCommands:    m.Run,
		Secrets:        m.Secrets,
		DataDirs:       m.Data,
		Network: sandbox.NetworkPolicy{
			AllowRegistries: false, // flipped on only during install steps
			AllowHosts:      m.Network,
		},
		OpenURL: m.OpenURL,
		Port:    port,
	}, nil
}

// runtimeFor maps a manifest runtime entry onto the shared toolchain
// request the session layer also consumes (see internal/toolchain), so
// a toolchain is provisioned identically under `run` and in a sandbox
// session. Managers without a known toolchain keep the historical
// behavior: no bootstrap steps, no env.
func runtimeFor(rt manifest.Runtime) (toolchain.Runtime, error) {
	switch rt.Manager {
	case "uv":
		// uv also provisions the Python version itself, so it covers
		// python+uv fully.
		return toolchain.Lookup("python+uv")
	}
	return toolchain.Runtime{Name: "none"}, nil
}

func portFromURL(raw string) (int, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("open URL %q: %w", raw, err)
	}
	if p := u.Port(); p != "" {
		return strconv.Atoi(p)
	}
	switch u.Scheme {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	}
	return 0, fmt.Errorf("open URL %q: cannot determine port", raw)
}
