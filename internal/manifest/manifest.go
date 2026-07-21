// Package manifest parses runanywhere.md files: structured markdown that
// describes how to install, run, and sandbox an app. The format is
// deliberately constrained so the deterministic path never needs an LLM.
package manifest

// Manifest is the parsed form of a runanywhere.md file.
type Manifest struct {
	// Name comes from the H1 heading.
	Name string
	// Description is the prose between the H1 and the first section heading.
	Description string

	Runtime Runtime
	// Install holds dependency install commands, run in order.
	Install []string
	Secrets []Secret
	// Network is the runtime egress allowlist (hostnames). Package
	// registries are implicitly allowed during install; runtime default
	// is deny except these hosts.
	Network []string
	// Data holds repo-relative paths that persist across restarts.
	Data []string

	// Run holds the serve command(s), run in order; the last one is
	// expected to stay in the foreground.
	Run []string
	// OpenURL is the URL to open in the browser once the app is serving.
	OpenURL string
}

// Runtime describes the language toolchain the app needs. The JSON tags
// are a public API (emitted by `runanywhere plan --json`); rename with care.
type Runtime struct {
	// Raw is the unparsed value, kept for display and diagnostics.
	Raw string `json:"raw"`
	// Language is lowercased, e.g. "python", "node".
	Language string `json:"language"`
	// Version is as written, e.g. "3.12". May be empty.
	Version string `json:"version,omitempty"`
	// Manager is the package manager from "managed with X". May be empty.
	Manager string `json:"manager,omitempty"`
}

// Secret is a named environment variable the app needs. Values are never
// stored in the manifest — RunAnywhere prompts the user and keeps them in
// the OS keychain. The JSON tags are a public API (emitted by
// `runanywhere plan --json`); rename with care.
type Secret struct {
	Name string `json:"name"`
	// Required defaults to true when the manifest doesn't say.
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}
