package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"runanywhere/internal/manifest"
	"runanywhere/internal/plan"
	"runanywhere/internal/preflight"
)

// planEnvelope is the machine-readable pre-flight: the same facts the
// approval screen shows (Summary IS the approval screen, verbatim), plus
// what an agent needs to hand approval back — the resolved dir and the
// digest. The JSON shape is a public API; change it deliberately.
type planEnvelope struct {
	AppID   string `json:"app_id"`
	RepoDir string `json:"repo_dir"`
	// Digest fingerprints RepoDir + Plan. `run --approved=<digest>`
	// refuses to start if it no longer matches.
	Digest string     `json:"digest"`
	Plan   *plan.Plan `json:"plan"`
	// Summary is preflight.Render's output — show this to the human,
	// unedited, when asking for approval.
	Summary string `json:"summary"`
	// RunCommand starts the app after approval, no terminal needed.
	RunCommand string `json:"run_command"`
}

// cmdPlan resolves, validates, and plans a target without booting
// anything, then reports the pre-flight facts plus the approval digest.
// This is how an agent moves the human gate into its own conversation:
// show Summary there, get a yes, run RunCommand.
func cmdPlan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: runanywhere plan [--json] <github-url | local-dir>")
	}

	repoDir, appID, err := resolveSource(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	m, err := manifest.Load(repoDir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s has no %s manifest — run `runanywhere generate %s` for drafting instructions", fs.Arg(0), manifest.Filename, repoDir)
		}
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	p, err := plan.Build(m)
	if err != nil {
		return err
	}

	env := planEnvelope{
		AppID:      appID,
		RepoDir:    repoDir,
		Digest:     plan.Digest(repoDir, p),
		Plan:       p,
		Summary:    preflight.Render(p),
		RunCommand: fmt.Sprintf("runanywhere run --approved=%s %s", plan.Digest(repoDir, p), repoDir),
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(env)
	}
	fmt.Println()
	fmt.Print(env.Summary)
	fmt.Println()
	fmt.Printf("Resolved dir  %s\n", env.RepoDir)
	fmt.Printf("Plan digest   %s\n", env.Digest)
	fmt.Println()
	fmt.Println("Nothing was booted. After a human approves the summary above, start")
	fmt.Println("the app without further prompts (pass the dir, not the URL — approval")
	fmt.Println("is bound to this exact checkout):")
	fmt.Println()
	fmt.Printf("  %s\n", env.RunCommand)
	return nil
}
