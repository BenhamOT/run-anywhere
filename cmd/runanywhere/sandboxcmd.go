package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"runanywhere/internal/sandbox"
	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
)

const sandboxUsage = `runanywhere sandbox — a persistent sandbox session: boot the VM once,
run commands in it repeatedly. Built for agents iterating on an untrusted
repo (build, test, read the failure, retry) where a VM boot per command
would be untenable.

Usage:
  runanywhere sandbox preflight <dir> [policy flags] [--json]
                                    show the session policy summary + approval digest
  runanywhere sandbox start <dir> [policy flags] [--name N] [--approved=DIGEST] [--json]
                                    approve and boot a session
  runanywhere sandbox exec <name> -- <command...>
                                    run a command in the session (exit code passes through)
  runanywhere sandbox logs <name> [-n lines]
  runanywhere sandbox list [--json]
  runanywhere sandbox stop <name>

Policy flags (fixed at start, shown at approval, never widened by an exec):
  --allow host1,host2   egress allowlist for every command (default: deny all)
  --registries          allow package-registry egress for the whole session,
                        so installs work; say so when asking for approval
  --forward P           forward guest port P to localhost (repeatable)
  --secret NAME         inject secret NAME from the keychain/environment as an
                        env var; value never touches disk or argv (repeatable)
  --setenv K=V          extra env for every command, $-expanded in the guest
                        (repeatable; never put secret values here)
  --idle DURATION       stop the session after this long without a command
                        (default 30m; 0 disables)
`

// cmdSandbox dispatches the session subcommands.
func cmdSandbox(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, sandboxUsage)
		return fmt.Errorf("missing sandbox subcommand")
	}
	switch args[0] {
	case "preflight":
		return cmdSandboxPreflight(args[1:])
	case "start":
		return cmdSandboxStart(ctx, args[1:])
	case "exec":
		return cmdSandboxExec(ctx, args[1:])
	case "logs":
		return cmdSandboxLogs(args[1:])
	case "list":
		return cmdSandboxList(args[1:])
	case "stop":
		return cmdSandboxStop(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Print(sandboxUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, sandboxUsage)
		return fmt.Errorf("unknown sandbox subcommand %q", args[0])
	}
}

// parseWithDir parses fs over args accepting the single positional <dir>
// either before or after the flags (Go's flag package stops at the first
// positional, and "sandbox start <dir> --allow …" is what people type).
func parseWithDir(fs *flag.FlagSet, args []string) (string, error) {
	var dir string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	switch {
	case dir == "" && fs.NArg() == 1:
		dir = fs.Arg(0)
	case dir != "" && fs.NArg() == 0:
	default:
		return "", fmt.Errorf("exactly one <dir> argument expected")
	}
	return dir, nil
}

// specFlags registers the session policy flags on fs and returns a builder
// that turns the parsed values plus the dir argument into a Spec.
func specFlags(fs *flag.FlagSet) func(dir string) (session.Spec, error) {
	name := fs.String("name", "work", "session name")
	allow := fs.String("allow", "", "comma-separated egress allowlist")
	registries := fs.Bool("registries", false, "allow package-registry egress for the whole session")
	idle := fs.Duration("idle", session.DefaultIdle, "idle shutdown timeout (0 disables)")
	var forwards intList
	fs.Var(&forwards, "forward", "guest port to forward to localhost (repeatable)")
	var secretNames stringList
	fs.Var(&secretNames, "secret", "secret name to inject from keychain/env (repeatable)")
	var setenv stringList
	fs.Var(&setenv, "setenv", "K=V env for every command, $-expanded in the guest (repeatable)")

	return func(dir string) (session.Spec, error) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return session.Spec{}, err
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return session.Spec{}, fmt.Errorf("%s is not a directory — sessions run on a local checkout", dir)
		}
		spec := session.Spec{
			Name:            *name,
			RepoDir:         abs,
			AllowRegistries: *registries,
			ForwardPorts:    forwards,
			SecretNames:     secretNames,
		}
		if *allow != "" {
			for _, h := range strings.Split(*allow, ",") {
				if h = strings.TrimSpace(h); h != "" {
					spec.AllowHosts = append(spec.AllowHosts, h)
				}
			}
		}
		if len(setenv) > 0 {
			spec.SetEnv = map[string]string{}
			for _, kv := range setenv {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" {
					return session.Spec{}, fmt.Errorf("--setenv wants K=V, got %q", kv)
				}
				spec.SetEnv[k] = v
			}
		}
		switch {
		case *idle == 0:
			spec.IdleSeconds = -1
		default:
			spec.IdleSeconds = int(idle.Seconds())
		}
		return spec, spec.Validate()
	}
}

// sessionPreflight is the JSON counterpart of Spec.Render — same facts,
// plus the digest `start --approved` checks. Shared by the CLI and MCP.
type sessionPreflight struct {
	Spec    session.Spec `json:"spec"`
	Digest  string       `json:"digest"`
	Summary string       `json:"summary"`
	// StartCommand boots the session after approval, no terminal needed.
	StartCommand string `json:"start_command"`
}

func makeSessionPreflight(spec session.Spec) sessionPreflight {
	var flags []string
	if len(spec.AllowHosts) > 0 {
		flags = append(flags, "--allow "+strings.Join(spec.AllowHosts, ","))
	}
	if spec.AllowRegistries {
		flags = append(flags, "--registries")
	}
	for _, p := range spec.ForwardPorts {
		flags = append(flags, fmt.Sprintf("--forward %d", p))
	}
	for _, s := range spec.SecretNames {
		flags = append(flags, "--secret "+s)
	}
	return sessionPreflight{
		Spec:    spec,
		Digest:  spec.Digest(),
		Summary: spec.Render(),
		StartCommand: fmt.Sprintf("runanywhere sandbox start --name %s %s --approved=%s %s",
			spec.Name, strings.Join(flags, " "), spec.Digest(), spec.RepoDir),
	}
}

func cmdSandboxPreflight(args []string) error {
	fs := flag.NewFlagSet("sandbox preflight", flag.ExitOnError)
	build := specFlags(fs)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	dir, err := parseWithDir(fs, args)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox preflight [flags] <dir>: %w", err)
	}
	spec, err := build(dir)
	if err != nil {
		return err
	}
	pf := makeSessionPreflight(spec)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(pf)
	}
	fmt.Println()
	fmt.Print(pf.Summary)
	fmt.Println()
	fmt.Printf("Session digest  %s\n\n", pf.Digest)
	fmt.Println("Nothing was booted. After a human approves the summary above:")
	fmt.Printf("\n  %s\n", pf.StartCommand)
	return nil
}

func cmdSandboxStart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox start", flag.ExitOnError)
	build := specFlags(fs)
	approved := fs.String("approved", "", "digest from `sandbox preflight`, standing in for the interactive prompt")
	jsonOut := fs.Bool("json", false, "emit the session state as JSON once ready")
	dir, err := parseWithDir(fs, args)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox start [flags] <dir>: %w", err)
	}
	spec, err := build(dir)
	if err != nil {
		return err
	}

	digest := spec.Digest()
	if *approved != "" {
		if *approved != digest {
			return fmt.Errorf("approved digest does not match this session policy (approved %s, policy is %s) — the policy changed since it was shown; run `runanywhere sandbox preflight` again and re-approve", *approved, digest)
		}
	} else {
		fmt.Println()
		fmt.Print(spec.Render())
		fmt.Println()
		ok, err := confirm("Approve and start this session? [y/N] ")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("Aborted; nothing was started.")
			return nil
		}
	}

	secretValues, err := session.ResolveSecrets(secrets.NewStore(), session.LocalAppID(spec.RepoDir), spec.SecretNames)
	if err != nil {
		return err
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	st, err := session.Start(ctx, session.StartOptions{
		Root:         root,
		Spec:         spec,
		SecretValues: secretValues,
		Progress:     os.Stderr,
	})
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	fmt.Printf("\nSession %q is ready.\n", spec.Name)
	for guest, host := range st.Forwards {
		fmt.Printf("  guest port %s → http://%s\n", guest, host)
	}
	fmt.Printf("\n  runanywhere sandbox exec %s -- <command>\n  runanywhere sandbox stop %s\n", spec.Name, spec.Name)
	return nil
}

func cmdSandboxExec(ctx context.Context, args []string) error {
	if len(args) >= 2 && args[1] == "--" {
		args = append(args[:1], args[2:]...)
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: runanywhere sandbox exec <name> -- <command...>")
	}
	name, shell := args[0], strings.Join(args[1:], " ")
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	code, err := session.Exec(ctx, root, name, shell, os.Stdout, os.Stderr)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCodeError{code}
	}
	return nil
}

func cmdSandboxLogs(args []string) error {
	fs := flag.NewFlagSet("sandbox logs", flag.ExitOnError)
	n := fs.Int("n", 200, "trailing lines to show (0 = all)")
	name, err := parseWithDir(fs, args)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox logs [-n lines] <name>: %w", err)
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	out, err := session.Logs(root, name, *n)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

func cmdSandboxList(args []string) error {
	fs := flag.NewFlagSet("sandbox list", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	infos, err := session.List(root)
	if err != nil {
		return err
	}
	if *jsonOut {
		if infos == nil {
			infos = []session.Info{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(infos)
	}
	if len(infos) == 0 {
		fmt.Println("No sandbox sessions.")
		return nil
	}
	for _, in := range infos {
		line := fmt.Sprintf("%-16s %-9s %s", in.State.Spec.Name, in.Live, in.State.Spec.RepoDir)
		if in.Uptime != "" {
			line += "  up " + in.Uptime
		}
		for guest, host := range in.State.Forwards {
			line += fmt.Sprintf("  %s→%s", guest, host)
		}
		if in.Live == "dead" {
			line += "  (stale — `runanywhere sandbox stop " + in.State.Spec.Name + "` cleans up)"
		}
		fmt.Println(line)
	}
	return nil
}

func cmdSandboxStop(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere sandbox stop <name>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	if err := session.Stop(ctx, root, args[0]); err != nil {
		return err
	}
	fmt.Printf("Session %q stopped.\n", args[0])
	return nil
}

// cmdSandboxDaemon (hidden) is the detached process behind `sandbox start`:
// it owns the VM and serves the session socket. Users never invoke it.
func cmdSandboxDaemon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox-daemon", flag.ExitOnError)
	root := fs.String("root", "", "session state root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *root == "" {
		return fmt.Errorf("sandbox-daemon is internal to `runanywhere sandbox start`")
	}
	backend, err := sandbox.ForHost()
	if err != nil {
		return err
	}
	return session.RunDaemon(ctx, *root, fs.Arg(0), backend)
}

// exitCodeError carries a guest command's exit status out to main, which
// exits with it verbatim so agents can script on `sandbox exec`.
type exitCodeError struct{ code int }

func (e exitCodeError) Error() string { return fmt.Sprintf("command exited with status %d", e.code) }

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

type intList []int

func (l *intList) String() string {
	parts := make([]string, len(*l))
	for i, n := range *l {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}
func (l *intList) Set(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return err
	}
	*l = append(*l, n)
	return nil
}
