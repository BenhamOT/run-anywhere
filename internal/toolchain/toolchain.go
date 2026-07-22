// Package toolchain maps a runtime request — "python3", "node",
// "python+uv" — to the deterministic commands and environment that make
// that toolchain usable inside a guest. plan.Build derives the request
// from a manifest's runtime entry; the session layer takes it directly
// as a Spec field. Both consume the same Runtime, so a toolchain behaves
// identically under `runanywhere run` and in a sandbox session.
//
// Picking a runtime grants no capability to the code that later runs:
// Setup commands are RunAnywhere-authored constants executed with
// install-phase (registry) egress before any user command, and Env only
// points toolchain state at the guest's own disk. That is why a session
// spec's runtime is not part of its approval digest.
package toolchain

import (
	"fmt"
	"sort"
	"strings"
)

// Runtime describes how to provision one toolchain inside the guest.
type Runtime struct {
	// Name is the canonical name; Lookup normalises aliases onto it.
	Name string
	// Setup are idempotent bootstrap commands (no-ops when the tool is
	// already present, so prebuilt base images can skip the work). They
	// run once with registry egress before any user command; user
	// commands never rerun them.
	Setup []string
	// Env is applied to every command, $-expanded in the guest — used
	// to keep toolchain state (venvs, caches) on the guest's own disk
	// rather than the shared /app mount, where heavy small-file IO is
	// slow and flaky over virtio-fs.
	Env map[string]string
	// FileExt is the extension one-shot snippet files should carry.
	FileExt string

	runFile string // fmt template, %s = guest file path; empty = no one-shot shape
}

// RunFile returns the shell command that executes the file at guest path
// p under this runtime, or "" when the runtime has no one-shot
// interpreter shape.
func (r Runtime) RunFile(p string) string {
	if r.runFile == "" {
		return ""
	}
	return fmt.Sprintf(r.runFile, p)
}

// runtimes is the supported set, keyed by canonical name. The guest base
// image is Ubuntu 24.04, which ships python3.12 — hence "python3" needs
// no Setup at all, which is what lets a zero-grant (no-egress) session
// still run Python.
var runtimes = map[string]Runtime{
	"none": {Name: "none"},
	"python3": {
		Name:    "python3",
		FileExt: ".py",
		runFile: "python3 %s",
	},
	"python+uv": {
		Name:    "python+uv",
		Setup:   []string{`command -v uv >/dev/null 2>&1 || curl -LsSf https://astral.sh/uv/install.sh | sh`},
		Env:     map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/.runanywhere/venv"},
		FileExt: ".py",
		runFile: "python3 %s",
	},
	"node": {
		Name:    "node",
		Setup:   []string{`command -v node >/dev/null 2>&1 || (sudo apt-get update -q && sudo apt-get install -y -q nodejs npm)`},
		FileExt: ".js",
		runFile: "node %s",
	},
}

var aliases = map[string]string{
	"":           "none",
	"python":     "python3",
	"python3.12": "python3",
	"uv":         "python+uv",
}

// Lookup resolves a runtime request to its Runtime, accepting aliases
// ("python" for "python3", "uv" for "python+uv") and the empty string
// (no toolchain).
func Lookup(name string) (Runtime, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if canon, ok := aliases[key]; ok {
		key = canon
	}
	rt, ok := runtimes[key]
	if !ok {
		return Runtime{}, fmt.Errorf("unknown runtime %q — supported: %s", name, strings.Join(Names(), ", "))
	}
	return rt, nil
}

// Names lists the canonical runtime names, sorted.
func Names() []string {
	names := make([]string, 0, len(runtimes))
	for n := range runtimes {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
