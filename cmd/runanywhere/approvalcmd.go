package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"runanywhere/internal/approval"
	"runanywhere/internal/approval/queue"
)

const approvalUsage = `runanywhere sandbox approval — raise a session policy for a human to
approve in the RunAnywhere window (runanywhere ui), and poll the decision.

Usage:
  runanywhere sandbox approval request [<dir | github-url>] [policy flags] [--json]
                                    file the policy as a pending request
  runanywhere sandbox approval status <id> [--wait D] [--json]
                                    report (and optionally wait for) the decision
  runanywhere sandbox approval cancel <id>
                                    withdraw a pending request

This is a separate verb from preflight on purpose: preflight is pure — it
computes a summary and boots nothing — while a request consumes one of the
queue's finite slots and pings a human. The policy flags are the same ones
start takes; a request and a start must describe the same policy through
the same parser.

A yes is single-use and expires after a few minutes; the start that spends
it must carry the same --approved digest as ever. Exit codes from status:
0 approved, 10 denied, 11 still pending after --wait, 12 expired.
`

// cmdSandboxApproval dispatches the approval subcommands.
func cmdSandboxApproval(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, approvalUsage)
		return fmt.Errorf("missing approval subcommand")
	}
	switch args[0] {
	case "request":
		return cmdApprovalRequest(ctx, args[1:])
	case "status":
		return cmdApprovalStatus(ctx, args[1:])
	case "cancel":
		return cmdApprovalCancel(args[1:])
	case "help", "-h", "--help":
		fmt.Print(approvalUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, approvalUsage)
		return fmt.Errorf("unknown approval subcommand %q", args[0])
	}
}

// approvalRequestOut is `approval request --json`.
type approvalRequestOut struct {
	ID           string    `json:"id"`
	Digest       string    `json:"digest"`
	ExpiresAt    time.Time `json:"expires_at"`
	Summary      string    `json:"summary"`
	StartCommand string    `json:"start_command"`
}

func cmdApprovalRequest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox approval request", flag.ExitOnError)
	sf := specFlags(fs)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	dir, err := parseWithDir(fs, args, false)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox approval request [flags] [<dir | github-url>]: %w", err)
	}
	if dir, err = resolveTarget(ctx, dir); err != nil {
		return err
	}
	// The same parser and builder as start: a request and a start must
	// describe the same policy, or the drift bug makeSessionPreflight
	// exists to prevent is recreated one level up.
	spec, err := sf.build(dir)
	if err != nil {
		return err
	}
	if spec.ZeroGrant() {
		return fmt.Errorf("this policy is zero-grant — there is nothing a human could approve; `runanywhere sandbox start` boots it with no ceremony")
	}
	store, err := queue.Open("")
	if err != nil {
		return err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	cwd, _ := os.Getwd()
	rec, err := store.Request(queue.KindStart, specJSON, spec.Digest(), spec.Render(), queue.Requester{
		PID: os.Getpid(), CWD: cwd, Client: "cli",
	})
	if err != nil {
		return err
	}
	pf := approval.Make(spec)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(approvalRequestOut{
			ID: rec.ID, Digest: rec.Digest, ExpiresAt: rec.ExpiresAt,
			Summary: rec.Summary, StartCommand: pf.StartCommand,
		})
	}
	fmt.Printf("Approval request %s raised; it expires %s.\n", rec.ID, rec.ExpiresAt.Format(time.RFC3339))
	fmt.Println("A human decides it in the RunAnywhere window (`runanywhere ui`).")
	fmt.Printf("\n  runanywhere sandbox approval status %s --wait 2m\n", rec.ID)
	fmt.Printf("\nOnce approved, start within %s:\n\n  %s\n", queue.DefaultApprovalTTL, pf.StartCommand)
	return nil
}

func cmdApprovalStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox approval status", flag.ExitOnError)
	wait := fs.Duration("wait", 0, "keep polling this long for a decision (the CLI may wait — it is its own process; the MCP tool never does)")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(argsAfterPositionals(args, 1)); err != nil {
		return err
	}
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: runanywhere sandbox approval status <id> [--wait D]")
	}
	id := args[0]
	store, err := queue.Open("")
	if err != nil {
		return err
	}
	started := time.Now()
	var rec *queue.Record
	for {
		if rec, err = store.Get(id); err != nil {
			return err
		}
		if rec.Status != queue.StatusPending || *wait == 0 || time.Since(started) >= *wait {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	// The exit codes carry the action; the text says what to do next.
	switch rec.Status {
	case queue.StatusApproved:
		if !*jsonOut {
			fmt.Printf("Approved by %s at %s — start within %s (the yes is single-use).\n",
				rec.DecidedBy, rec.Decided.Format(time.RFC3339), time.Until(rec.ApprovalExpires).Round(time.Second))
		}
		return nil
	case queue.StatusDenied:
		reason := rec.DenyReason
		if reason == "" {
			reason = "(no reason given)"
		}
		fmt.Fprintf(os.Stderr, "DENIED: %s\nDo NOT raise the same policy again — ask the human what to change.\n", reason)
		return exitCodeError{10}
	case queue.StatusPending:
		elapsed := time.Since(rec.Created).Round(time.Second)
		remaining := time.Until(rec.ExpiresAt).Round(time.Second)
		fmt.Fprintf(os.Stderr, "Still pending after %s — the request expires in %s. A human decides it in the RunAnywhere window.\n", elapsed, remaining)
		return exitCodeError{11}
	case queue.StatusExpired:
		// With enforcement on, mentioning the --approved fallback would be
		// an instruction to attempt the bypass; without it, it is the
		// honest description of the other path.
		msg := "EXPIRED — the human may not have the RunAnywhere window open."
		if !queue.RequireGUI() {
			msg += " This machine does not require GUI approval, so a human can also approve the preflight summary directly and start with --approved."
		}
		fmt.Fprintln(os.Stderr, msg)
		return exitCodeError{12}
	default: // canceled, consumed
		fmt.Fprintf(os.Stderr, "Request %s is %s.\n", id, rec.Status)
		return nil
	}
}

func cmdApprovalCancel(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere sandbox approval cancel <id>")
	}
	store, err := queue.Open("")
	if err != nil {
		return err
	}
	if _, err := store.Cancel(args[0]); err != nil {
		return err
	}
	fmt.Printf("Approval request %s canceled.\n", args[0])
	return nil
}
