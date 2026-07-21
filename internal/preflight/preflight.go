// Package preflight renders the human-readable approval screen shown
// before anything runs. This is the primary defense against malicious
// manifests: the user sees, in plain language, everything the app gets.
package preflight

import (
	"fmt"
	"strings"

	"runanywhere/internal/plan"
)

// Render returns the approval summary for a plan.
func Render(p *plan.Plan) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("%s wants:", p.AppName)
	w("")
	w("  Runtime      %s", p.Runtime.Raw)

	if len(p.Secrets) == 0 {
		w("  Secrets      none")
	} else {
		for i, s := range p.Secrets {
			label := "  Secrets      "
			if i > 0 {
				label = "               "
			}
			req := "required"
			if !s.Required {
				req = "optional"
			}
			desc := ""
			if s.Description != "" {
				desc = " — " + s.Description
			}
			w("%s%s (%s)%s", label, s.Name, req, desc)
		}
	}

	if len(p.Network.AllowHosts) == 0 {
		w("  Network      none at runtime (package registries during install only)")
	} else {
		w("  Network      %s (plus package registries during install)", strings.Join(p.Network.AllowHosts, ", "))
	}

	if len(p.DataDirs) == 0 {
		w("  Data         nothing persisted")
	} else {
		w("  Data         %s — kept in a private folder for this app", strings.Join(p.DataDirs, ", "))
	}

	w("")
	w("It will run these commands in an isolated sandbox:")
	for _, c := range p.ToolchainSteps {
		w("  prepare  $ %s", c)
	}
	for _, c := range p.InstallSteps {
		w("  install  $ %s", c)
	}
	for _, c := range p.RunCommands {
		w("  run      $ %s", c)
	}
	w("")
	w("Nothing outside the sandbox and the data folder above is touched.")
	return b.String()
}
