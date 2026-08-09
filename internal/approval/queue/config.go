package queue

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Enforcement is opt-in and OFF by default, and that line holds:
// mandatory-by-default would break every existing agent flow and the
// documented skill; it would break the headless Linux user CLAUDE.md names
// as primary (in CI there is no desktop session — the same reasoning that
// declined the Linux secret store); and it would make the GUI a runtime
// dependency of the CLI, which is an "installs nothing" violation in
// spirit.
//
// The gate is a FILE, never an environment variable: env is inherited from
// whatever launched the process — the agent's own harness — so an env var
// would let the agent's environment decide whether the agent needs a
// human. Per-machine, per-user; never per-repo, which an agent could
// create in a repo it was handed.

// config is the on-disk shape of os.UserConfigDir()/runanywhere/config.json.
type config struct {
	Approval struct {
		RequireGUI bool `json:"require_gui"`
	} `json:"approval"`
}

// ConfigPath is where the enforcement setting lives.
func ConfigPath() (string, error) {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfg, "runanywhere", "config.json"), nil
}

// RequireGUI reports whether starts above zero-grant must consume a
// GUI-approved queue record. Missing or unreadable config means false —
// the default changes nothing.
func RequireGUI() bool {
	path, err := ConfigPath()
	if err != nil {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil {
		return false
	}
	return c.Approval.RequireGUI
}
