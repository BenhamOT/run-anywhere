package uiserver

// M9: the agent-led composer — the operator describes the sandbox they
// want in words, and their own Claude Code CLI drafts the policy.
//
// Why this does not break "the UI may compose a policy only where the
// human is the composer": that rule's real content is that the composer
// and the approver must be DIFFERENT parties — an approval screen composed
// and approved by the same party is not an approval, which is true of an
// agent that approves its own spec and equally true of a rubber stamp. On
// this path Claude composes and the human approves, which is exactly the
// relationship the MCP preflight flow already has (agent proposes, human
// reads the digest-pinned summary, start refuses on drift). What makes it
// safe is the unchanged ceremony, not the identity of the typist:
//
//   - The draft is DATA. It prefills the new-sandbox form; the human can
//     edit every field, and nothing boots from a draft.
//   - The preview and create routes are untouched: the summary is
//     Spec.Render() verbatim, Approve unlocks only after the summary is
//     scrolled to its end, and the server recomputes the digest from the
//     spec it is about to boot.
//   - The compose run itself has NO capability surface: no MCP servers
//     (an empty --strict-mcp-config), the CLI's built-in host tools
//     disallowed. Text in, text out. It cannot read the machine, so a
//     draft can only reflect the description — a limit stated in the UI:
//     Claude has not seen the repo.
//
// RunAnywhere stays keyless and LLM-free in itself: this runs the
// operator's own `claude` CLI exactly as the assist pane does, and with no
// CLI on PATH the describe pane says so and the manual form is unchanged.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"runanywhere/internal/capability"
	"runanywhere/internal/toolchain"
)

// composeJobKey is the job-slot key for compose runs. It is not a valid
// session name (parentheses are outside the name alphabet), so it can
// never collide with a real box's slot — and one compose at a time is the
// right bound for a pane a single human drives.
const composeJobKey = "(new)"

func (c *claudeCLI) Compose(ctx context.Context, description string, activity []string, emit func(string)) (*specDraft, error) {
	final, err := c.invoke(ctx, claudeInvocation{
		prompt:          composePrompt(description, activity),
		mcp:             false,
		disallowedTools: assistDisallowedTools,
	}, emit)
	if err != nil {
		return nil, err
	}
	draft, perr := parseSpecDraft(final.Result)
	if perr != nil {
		return nil, fmt.Errorf("claude did not produce a usable policy draft: %v", perr)
	}
	return draft, nil
}

// composePrompt carries everything the draft can be built from: the
// vocabularies this binary can actually provision and grant, the
// least-privilege rules, the request memory, and the operator's
// description. Claude gets no tools, so the prompt is the whole world.
func composePrompt(description string, activity []string) string {
	var b strings.Builder
	b.WriteString("You draft the policy for a NEW RunAnywhere sandbox: an isolated VM with deny-by-default network egress and no host filesystem access except one approved directory.\n")
	b.WriteString("The operator described what they want; the description is at the end. Your draft prefills a form the operator reviews, edits, and approves — it starts nothing by itself, and a human reads every grant before anything boots.\n\n")
	b.WriteString("The policy fields, all optional:\n")
	b.WriteString("  name: lowercase letters, digits, hyphens (max 41 chars).\n")
	b.WriteString("  repo_dir: a local directory mounted read-write at /app. Set it ONLY when the description names a local path. Never invent one and never use a URL. Empty means a private scratch workspace.\n")
	b.WriteString("  runtime: one of " + strings.Join(toolchain.Names(), ", ") + ".\n")
	b.WriteString("  packages: dependencies installed at boot with the runtime's package manager. These are a grant and go on the approval screen.\n")
	b.WriteString("  allow_hosts: the egress allowlist — exact hostnames only, no wildcards, no URLs. Everything not listed is denied.\n")
	b.WriteString("  allow_registries: boolean — the runtime's package registries stay reachable all session, for installs mid-session.\n")
	b.WriteString(composeCapabilityLines())
	b.WriteString("  persist: boolean — the guest disk survives a stop. Set it ONLY when the description asks for a durable, reusable environment.\n")
	b.WriteString("  forward_ports: guest ports forwarded to localhost, for servers the operator wants to reach.\n")
	b.WriteString("  secret_names: names of secrets injected as environment variables. Set ONLY names the description gives; never values.\n")
	b.WriteString("  set_env: plain environment variables (never secrets).\n")
	b.WriteString("  idle_seconds (0 = 30m default, negative = none) and max_age_seconds (0 = no cap).\n\n")
	b.WriteString("Next to the policy you may draft ONE managed process — the long-running command the box exists to run (a dev server, a worker). It starts after the boot, under the approved policy, and is not itself a grant:\n")
	b.WriteString("  process: {\"name\": same alphabet as the sandbox name, \"command\": the guest shell command (run in /app), \"ready_port\": the port it listens on, 0 when it has none}.\n")
	b.WriteString("Set it when the description asks for something long-running; leave it out for a box that only runs ad-hoc commands.\n\n")
	b.WriteString("Rules:\n")
	b.WriteString("- Work out the process FIRST, then derive the policy from what the process needs: the packages it imports, the hosts it calls, and — when the operator must reach it from their own machine — its port in forward_ports. A process port that forward_ports does not list runs fine and is unreachable from the operator's browser, which is the failure to design away here.\n")
	b.WriteString("- Least privilege. Grant only what the description clearly needs. When unsure, leave the field out — the operator can add it on the form, and a missing grant fails safe while a stray one does not.\n")
	b.WriteString("- You have no tools and have not seen the operator's machine or repository. Draft from the description alone; say in the explanation what you assumed.\n")
	b.WriteString("- Reply with a short explanation (one line per grant, saying why it is needed), then exactly one fenced code block whose info string is " + specFenceTag + ", containing one JSON object: {\"explanation\": \"...\", \"spec\": { the fields above }, \"process\": { as above, or omit it }}.\n")
	b.WriteString(activitySection(activity))
	b.WriteString("\nOperator description:\n")
	b.WriteString(description)
	return b.String()
}

// composeCapabilityLines lists the named capabilities with their
// summaries, so a draft can pick one for what it actually grants.
func composeCapabilityLines() string {
	names := capability.Names()
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("  capabilities: named grants that expand into scoped hosts plus the secret names their connectors read. Available:\n")
	for _, n := range names {
		line := "    - " + n
		if c, err := capability.Lookup(n); err == nil && c.Summary != "" {
			line += ": " + c.Summary
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// composeRequest is the POST body: the operator's description, nothing
// else. The 4 KB body cap in the guard bounds it.
type composeRequest struct {
	Description string `json:"description"`
}

func (s *Server) handleComposeNew(w http.ResponseWriter, r *http.Request) {
	if err := s.assist.Available(); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{
			Error:  err.Error(),
			Kind:   "unavailable",
			Source: "disk",
		})
		return
	}
	var req composeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON with description", Kind: "invalid", Source: "disk"})
		return
	}
	description := strings.TrimSpace(req.Description)
	if description == "" {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "the description is empty — say what the sandbox is for", Kind: "invalid", Source: "disk"})
		return
	}
	// The compose run gets the machine-wide memory, not one box's: a draft
	// is for a box that does not exist yet, and the failures worth knowing
	// about (a taken name, a refused host on a recent create) span sessions.
	activity := activityLines(s.activity.recent("", 8))
	s.startResultJob(w, composeJobKey, "compose", func(ctx context.Context, emit func(string)) (any, error) {
		draft, err := s.assist.Compose(ctx, description, activity, emit)
		if err != nil {
			return nil, err
		}
		return draft, nil
	})
}
