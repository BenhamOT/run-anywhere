package plan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// Digest fingerprints a plan for out-of-band approval: `runanywhere plan`
// reports it, a human approves the summary in whatever surface the agent
// showed it in, and `run --approved=<digest>` recomputes it from the same
// repo dir and refuses to start if it changed — so approval always covers
// the plan that was actually shown, not whatever the dir contains now.
//
// The digest binds the resolved repo dir as well as the plan facts: approval
// of a plan from one checkout must not authorize running another. It is
// sha256 over the canonical JSON encoding (Go marshals struct fields in
// declaration order and map keys sorted, so the encoding is deterministic).
func Digest(repoDir string, p *Plan) string {
	payload := struct {
		RepoDir string `json:"repo_dir"`
		Plan    *Plan  `json:"plan"`
	}{repoDir, p}
	b, err := json.Marshal(payload)
	if err != nil {
		// A Plan is plain data; Marshal cannot fail on it. Panic rather
		// than return an error every caller would have to invent handling
		// for.
		panic(fmt.Sprintf("plan digest: %v", err))
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}
