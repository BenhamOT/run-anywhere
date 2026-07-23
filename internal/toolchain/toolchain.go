// Package toolchain maps a runtime request — "python3", "node", "go",
// "python+uv" — to the deterministic commands and environment that make
// that toolchain usable inside a guest. The session layer consumes it as
// a Spec field, so an agent can name a language and get a working
// interpreter or compiler without knowing how the guest provisions it.
//
// Picking a runtime grants no capability to the code that later runs:
// Setup commands are RunAnywhere-authored constants executed with
// install-phase (registry) egress before any user command, and Env only
// points toolchain state at the guest's own disk. That is why a session
// spec's runtime is not part of its approval digest.
//
// Package installs are different: they pull agent-chosen code into the
// guest, so they ARE a grant. InstallCommand builds the runtime's
// package-manager invocation from a validated package list; the session
// layer puts that list on the approval screen and in the digest.
package toolchain

import (
	"fmt"
	"regexp"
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
	// to keep toolchain state (venvs, caches, module dirs) on the
	// guest's own disk rather than the shared /app mount, where heavy
	// small-file IO is slow and flaky over virtio-fs.
	Env map[string]string
	// FileExt is the extension one-shot snippet files should carry.
	FileExt string
	// PackageManager names the tool InstallCommand invokes ("pip",
	// "npm", "gem") for approval screens; empty means this runtime has
	// no package installer.
	PackageManager string

	runFile   string // fmt template, %s = guest file path; empty = no one-shot shape
	installer string // fmt template, %s = quoted package list; empty = no installer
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

// pkgName is the safe alphabet for package requests: names, scopes
// (@scope/pkg), extras (pkg[extra]) and version pins (pkg==1.2, pkg@4).
// No whitespace, no quotes, no shell metacharacters, and no leading "-"
// so a package can never be smuggled in as a flag.
var pkgName = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._+\[\]<>=~^,:!/-]*$`)

// ValidatePackages checks that this runtime can install pkgs and that
// every name is safe to place on a shell command line.
func (r Runtime) ValidatePackages(pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	if r.installer == "" {
		return fmt.Errorf("runtime %q has no package installer — use one of %s, or run the project's own install command in a session that allows registries", r.Name, strings.Join(installerNames(), ", "))
	}
	for _, p := range pkgs {
		if !pkgName.MatchString(p) {
			return fmt.Errorf("invalid package name %q", p)
		}
	}
	return nil
}

// InstallCommand returns the shell command that installs pkgs with this
// runtime's package manager. The command is safe to run with
// install-phase (registry) egress; packages land on the guest's own
// disk, never the /app mount.
func (r Runtime) InstallCommand(pkgs []string) (string, error) {
	if len(pkgs) == 0 {
		return "", fmt.Errorf("no packages to install")
	}
	if err := r.ValidatePackages(pkgs); err != nil {
		return "", err
	}
	quoted := make([]string, len(pkgs))
	for i, p := range pkgs {
		quoted[i] = "'" + p + "'" // pkgName forbids quotes, so this is airtight
	}
	return fmt.Sprintf(r.installer, strings.Join(quoted, " ")), nil
}

// aptInstall is the standard idempotent bootstrap shape: install pkgs via
// apt only when probe is missing from the guest.
func aptInstall(probe string, pkgs string) string {
	return fmt.Sprintf(`command -v %s >/dev/null 2>&1 || (sudo apt-get update -q && sudo apt-get install -y -q %s)`, probe, pkgs)
}

// pipInstall bootstraps pip itself if needed (the Ubuntu cloud image
// ships python3 but not pip), then installs into the user site — no
// root, and --break-system-packages because Ubuntu marks the system
// interpreter externally managed (PEP 668).
const pipInstall = `command -v pip3 >/dev/null 2>&1 || (sudo apt-get update -q && sudo apt-get install -y -q python3-pip); pip3 install --user --break-system-packages %s`

// runtimes is the supported set, keyed by canonical name. The guest base
// image is Ubuntu 24.04, which ships python3.12 and bash — hence those
// need no Setup at all, which is what lets a zero-grant (no-egress)
// session still run Python or shell.
var runtimes = map[string]Runtime{
	"none": {Name: "none"},
	"python3": {
		Name:           "python3",
		FileExt:        ".py",
		runFile:        "python3 %s",
		PackageManager: "pip",
		installer:      pipInstall,
	},
	"python+uv": {
		Name:           "python+uv",
		Setup:          []string{`command -v uv >/dev/null 2>&1 || curl -LsSf https://astral.sh/uv/install.sh | sh`},
		Env:            map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/.runanywhere/venv"},
		FileExt:        ".py",
		runFile:        "python3 %s",
		PackageManager: "pip",
		installer:      pipInstall,
	},
	"node": {
		Name:  "node",
		Setup: []string{aptInstall("node", "nodejs npm")},
		// Global installs land in a user-writable prefix on the guest
		// disk; NODE_PATH makes them require()-able and PATH makes
		// their binaries runnable.
		Env: map[string]string{
			"NPM_CONFIG_PREFIX": "$HOME/.runanywhere/npm",
			"NODE_PATH":         "$HOME/.runanywhere/npm/lib/node_modules",
			"PATH":              "$HOME/.runanywhere/npm/bin:$PATH",
		},
		FileExt:        ".js",
		runFile:        "node %s",
		PackageManager: "npm",
		installer:      `npm install -g --no-fund --no-audit %s`,
	},
	"bash": {
		Name:    "bash",
		FileExt: ".sh",
		runFile: "bash %s",
	},
	"go": {
		Name:  "go",
		Setup: []string{aptInstall("go", "golang-go")},
		Env: map[string]string{
			"GOPATH":  "$HOME/.runanywhere/go",
			"GOCACHE": "$HOME/.runanywhere/go-cache",
		},
		FileExt: ".go",
		runFile: "go run %s",
	},
	"rust": {
		Name:    "rust",
		Setup:   []string{aptInstall("rustc", "rustc")},
		FileExt: ".rs",
		runFile: `d=$(mktemp -d) && rustc -o "$d/main" %s && "$d/main"`,
	},
	"ruby": {
		Name:           "ruby",
		Setup:          []string{aptInstall("ruby", "ruby-full")},
		FileExt:        ".rb",
		runFile:        "ruby %s",
		PackageManager: "gem",
		installer:      `gem install --user-install %s`,
	},
}

var aliases = map[string]string{
	"":           "none",
	"python":     "python3",
	"python3.12": "python3",
	"uv":         "python+uv",
	"javascript": "node",
	"js":         "node",
	"nodejs":     "node",
	"sh":         "bash",
	"shell":      "bash",
	"golang":     "go",
}

// Lookup resolves a runtime request to its Runtime, accepting aliases
// ("python" for "python3", "golang" for "go") and the empty string (no
// toolchain).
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

// installerNames lists the runtimes that have a package installer, sorted.
func installerNames() []string {
	var names []string
	for n, rt := range runtimes {
		if rt.installer != "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}
