package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"runanywhere/internal/fetch"
	"runanywhere/internal/sandbox"
	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
)

const sandboxUsage = `runanywhere sandbox — a persistent sandbox session: boot it once,
run commands in it repeatedly. Built for agents iterating on untrusted
code (build, test, read the failure, retry) where a fresh sandbox per
command would be untenable.

Usage:
  runanywhere sandbox preflight [<dir | github-url>] [policy flags] [--json]
                                    show the session policy summary + approval digest
  runanywhere sandbox start [<dir | github-url>] [policy flags] [--name N] [--approved=DIGEST] [--json]
                                    approve and boot a session
  runanywhere sandbox exec <name> -- <command...>
                                    run a command in the session (exit code passes through)
  runanywhere sandbox install <name> <package...>
                                    install packages with the session runtime's package
                                    manager (needs a session approved with --registries)
  runanywhere sandbox logs <name> [-n lines]
  runanywhere sandbox list [--json]
  runanywhere sandbox process <subcommand>
                                    long-running processes inside a session:
                                    start, stop, list, logs (see below)
  runanywhere sandbox pause <name>  suspend the guest; nothing runs until resume
  runanywhere sandbox resume <name> bring a paused or stopped environment back
  runanywhere sandbox stop <name>   stop it (a --persist environment keeps its disk)
  runanywhere sandbox destroy <name>
                                    stop it and delete its disk and workspace

The words after -- are one command's argv, not a line of shell source:
they are passed through as given, so quoting survives and nothing is
re-split. Ask for a shell when you want shell syntax —

  runanywhere sandbox exec work -- python3 -c 'print(40+2)'
  runanywhere sandbox exec work -- sh -c 'cd /app && pytest -q | tail -5'

An exec runs a command and waits for it to end. Something meant to keep
running — a dev server, a worker — is a process instead:

  runanywhere sandbox process start <session> <process> [--ready-port N] [--autostart] -- <command...>
  runanywhere sandbox process stop <session> <process>
  runanywhere sandbox process start <session> <process>   (start it again by name)
  runanywhere sandbox process list <session> [--json]
  runanywhere sandbox process logs <session> <process> [-n lines]

A process gets a name, its own log inside the guest, a status the guest is
asked for, and an off switch. It never sits in the exec queue, and a session
with one running does not idle out. --ready-port waits for it to listen
before returning; --autostart runs it again on every boot of a --persist
environment. It grants nothing an exec did not already: same
policy, same egress, same secrets, same mount.

The positional argument is optional: a local dir is mounted read-write at
/app; a GitHub URL is fetched (tarball, no git needed) to a local cache
dir first — preflight reports the resolved dir, and approval binds to it.
Without either, the session gets a private scratch workspace at /app. A
session that asks for nothing — no dir, no network, no registries, no
packages, no secrets, no capabilities, no forwarded ports, and nothing
kept after it stops — is "zero-grant" and starts without the approval
step, because there is nothing a human could meaningfully approve.

Policy flags (fixed at start, shown at approval, never widened by an exec):
  --allow host1,host2   egress allowlist for every command (default: deny all)
  --registries          add the runtime's package registries to the allowlist
                        for the whole session, so installs work at any time.
                        The deny-by-default firewall stays on; the approval
                        screen lists the exact hosts this grants
  --pkg NAME            install NAME with the runtime's package manager when
                        the session starts (repeatable; part of the digest —
                        this is how an agent proposes dependencies)
  --forward P           forward guest port P to localhost (repeatable)
  --secret NAME         inject secret NAME from the keychain/environment as an
                        env var; value never touches disk or argv (repeatable)
  --capability NAME     grant a named agent capability — a scoped egress
                        allowlist plus the secrets its connector reads, e.g.
                        email-gmail or llm-anthropic (repeatable; part of the
                        digest). For an agent that runs inside the box.
  --persist             keep the environment's disk when it stops, so
                        "sandbox resume" re-attaches to the same box instead
                        of booting a fresh one. Everything it installs or
                        writes stays on your machine until "sandbox destroy",
                        and the disk is bound to this policy's digest — a
                        different policy cannot re-attach to it
  --setenv K=V          extra env for every command, $-expanded in the guest
                        (repeatable; never put secret values here)
  --runtime NAME        toolchain provisioned before any command runs
                        (python3, python+uv, node, go, rust, ruby, bash;
                        grants no capability)
  --idle DURATION       stop the session after this long without a command
                        (default 30m; 0 disables)
  --max-age DURATION    hard lifetime cap, active or not (default: none)
`

// cmdSandbox dispatches the session subcommands.
func cmdSandbox(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, sandboxUsage)
		return fmt.Errorf("missing sandbox subcommand")
	}
	switch args[0] {
	case "preflight":
		return cmdSandboxPreflight(ctx, args[1:])
	case "start":
		return cmdSandboxStart(ctx, args[1:])
	case "exec":
		return cmdSandboxExec(ctx, args[1:])
	case "install":
		return cmdSandboxInstall(ctx, args[1:])
	case "logs":
		return cmdSandboxLogs(args[1:])
	case "list":
		return cmdSandboxList(args[1:])
	case "process", "processes":
		return cmdSandboxProcess(ctx, args[1:])
	case "pause":
		return cmdSandboxPause(args[1:])
	case "resume":
		return cmdSandboxResume(ctx, args[1:])
	case "stop":
		return cmdSandboxStop(ctx, args[1:])
	case "destroy":
		return cmdSandboxDestroy(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Print(sandboxUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, sandboxUsage)
		return fmt.Errorf("unknown sandbox subcommand %q", args[0])
	}
}

// parseWithDir parses fs over args accepting a single positional <dir>
// either before or after the flags (Go's flag package stops at the first
// positional, and "sandbox start <dir> --allow …" is what people type).
// With required=false the positional may be absent (repo-less sessions).
func parseWithDir(fs *flag.FlagSet, args []string, required bool) (string, error) {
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
	case fs.NArg() == 0:
	default:
		return "", fmt.Errorf("at most one <dir> argument expected")
	}
	if required && dir == "" {
		return "", fmt.Errorf("missing argument")
	}
	return dir, nil
}

// specFlags registers the session policy flags on fs and returns a builder
// that turns the parsed values plus the dir argument into a Spec.
func specFlags(fs *flag.FlagSet) func(dir string) (session.Spec, error) {
	name := fs.String("name", "work", "session name")
	allow := fs.String("allow", "", "comma-separated egress allowlist")
	registries := fs.Bool("registries", false, "let the session reach its runtime's package registries at any time, so installs work mid-session (the deny-by-default firewall stays on; see the approval screen for the exact hosts)")
	runtime := fs.String("runtime", "", "toolchain to provision before any command runs (python3, python+uv, node, go, rust, ruby, bash)")
	var pkgs stringList
	fs.Var(&pkgs, "pkg", "package to install with the runtime's package manager at session start (repeatable; part of the approval digest)")
	idle := fs.Duration("idle", session.DefaultIdle, "idle shutdown timeout (0 disables)")
	maxAge := fs.Duration("max-age", 0, "hard lifetime cap regardless of activity (0 = none)")
	var forwards intList
	fs.Var(&forwards, "forward", "guest port to forward to localhost (repeatable)")
	var secretNames stringList
	fs.Var(&secretNames, "secret", "secret name to inject from keychain/env (repeatable)")
	var caps stringList
	fs.Var(&caps, "capability", "named agent capability to grant, e.g. email-gmail (scoped egress + secrets; repeatable; part of the digest)")
	persist := fs.Bool("persist", false, "keep the environment's disk when it stops, so `sandbox resume` re-attaches to the same box (part of the digest; removed by `sandbox destroy`)")
	var setenv stringList
	fs.Var(&setenv, "setenv", "K=V env for every command, $-expanded in the guest (repeatable)")

	return func(dir string) (session.Spec, error) {
		abs := ""
		if dir != "" {
			var err error
			if abs, err = filepath.Abs(dir); err != nil {
				return session.Spec{}, err
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return session.Spec{}, fmt.Errorf("%s is not a directory — sessions run on a local checkout (or omit <dir> for a scratch workspace)", dir)
			}
		}
		spec := session.Spec{
			Name:            *name,
			RepoDir:         abs,
			Runtime:         *runtime,
			Packages:        pkgs,
			AllowRegistries: *registries,
			Capabilities:    caps,
			Persist:         *persist,
			ForwardPorts:    forwards,
			SecretNames:     secretNames,
			MaxAgeSeconds:   int(maxAge.Seconds()),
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
	Spec   session.Spec `json:"spec"`
	Digest string       `json:"digest"`
	// ZeroGrant means the policy asks for nothing approvable, so
	// StartCommand needs no --approved digest.
	ZeroGrant bool   `json:"zero_grant"`
	Summary   string `json:"summary"`
	// StartCommand boots the session after approval, no terminal needed.
	StartCommand string `json:"start_command"`
}

// sortedKeys gives a map's keys in a stable order, so anything rendered from
// a map reads the same on every run.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// makeSessionPreflight renders the approval summary, its digest, and the
// command that boots exactly the session just described.
//
// "Exactly" is the whole job. The command is built as an argv and quoted on
// the way out (session.ShellCommand), because a repo dir or a --setenv value
// may contain spaces; and it must carry every flag the summary reflects, not
// only the grant-bearing ones. Those are separate failure modes and both have
// bitten: omitting a non-grant knob like --idle boots a session that stops
// itself after 30m when the human just read "no timeout", and omitting
// --setenv — which IS in the digest, though it is not a grant and not in
// ZeroGrant — prints a command whose own --approved value it cannot produce,
// so start refuses outright.
//
// The rule: a flag belongs here if it can change what Render() says or what
// Digest() covers. Adding a spec field means asking both questions.
func makeSessionPreflight(spec session.Spec) sessionPreflight {
	argv := []string{"runanywhere", "sandbox", "start", "--name", spec.Name}
	add := func(words ...string) { argv = append(argv, words...) }

	if len(spec.AllowHosts) > 0 {
		add("--allow", strings.Join(spec.AllowHosts, ","))
	}
	if spec.AllowRegistries {
		add("--registries")
	}
	if spec.Runtime != "" {
		add("--runtime", spec.Runtime)
	}
	for _, p := range spec.Packages {
		add("--pkg", p)
	}
	for _, c := range spec.Capabilities {
		add("--capability", c)
	}
	if spec.Persist {
		add("--persist")
	}
	for _, p := range spec.ForwardPorts {
		add("--forward", strconv.Itoa(p))
	}
	for _, s := range spec.SecretNames {
		add("--secret", s)
	}
	// Sorted, because Go map order is random and a command line that
	// reshuffles between two runs of the same preflight looks to a human
	// like the policy moved. Render sorts these keys for the same reason.
	for _, k := range sortedKeys(spec.SetEnv) {
		add("--setenv", k+"="+spec.SetEnv[k])
	}
	// The lifecycle knobs grant nothing and stay out of the digest, but they
	// are on the approval screen, so a command that drops them describes one
	// session and boots another. Emitted only when they differ from the
	// default, so the common case stays short.
	if idle := spec.Idle(); idle != session.DefaultIdle {
		add("--idle", idle.String())
	}
	if maxAge := spec.MaxAge(); maxAge > 0 {
		add("--max-age", maxAge.String())
	}
	// Zero-grant specs need no digest on start; everything else does.
	if !spec.ZeroGrant() {
		add("--approved=" + spec.Digest())
	}
	if spec.RepoDir != "" {
		add(spec.RepoDir)
	}
	cmd := session.ShellCommand(argv)
	return sessionPreflight{
		Spec:         spec,
		Digest:       spec.Digest(),
		ZeroGrant:    spec.ZeroGrant(),
		Summary:      spec.Render(),
		StartCommand: cmd,
	}
}

// resolveTarget turns the positional session target into a local dir: a
// directory path is used in place; anything else is treated as a GitHub
// URL and fetched (tarball, no git) into the local source cache. The
// resolved dir — not the URL — is what the spec records and what
// approval binds to.
func resolveTarget(ctx context.Context, target string) (string, error) {
	if target == "" {
		return "", nil
	}
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		return filepath.Abs(target)
	}
	// Only an explicit github.com reference is treated as a URL — a
	// mistyped local path must not turn into a network fetch.
	if !strings.Contains(target, "github.com") {
		return "", fmt.Errorf("%q is not a local directory — pass a checkout, a github.com URL, or omit it for a scratch workspace", target)
	}
	src, err := fetch.ParseSource(target)
	if err != nil {
		return "", err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "runanywhere", "src", src.Owner+"-"+src.Repo)
	// Progress goes to stderr: `preflight --json` shares this path and
	// its stdout must stay parseable.
	fmt.Fprintf(os.Stderr, "Fetching %s…\n", src)
	if err := fetch.Download(ctx, src, dir); err != nil {
		return "", err
	}
	return dir, nil
}

func cmdSandboxPreflight(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox preflight", flag.ExitOnError)
	build := specFlags(fs)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	dir, err := parseWithDir(fs, args, false)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox preflight [flags] [<dir | github-url>]: %w", err)
	}
	if dir, err = resolveTarget(ctx, dir); err != nil {
		return err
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
	if pf.ZeroGrant {
		fmt.Println("This policy is zero-grant — no network, no secrets, no host access —")
		fmt.Println("so `sandbox start` needs no approval digest:")
	} else {
		fmt.Println("Nothing was booted. After a human approves the summary above:")
	}
	fmt.Printf("\n  %s\n", pf.StartCommand)
	return nil
}

func cmdSandboxStart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox start", flag.ExitOnError)
	build := specFlags(fs)
	approved := fs.String("approved", "", "digest from `sandbox preflight`, standing in for the interactive prompt")
	jsonOut := fs.Bool("json", false, "emit the session state as JSON once ready")
	dir, err := parseWithDir(fs, args, false)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox start [flags] [<dir | github-url>]: %w", err)
	}
	if dir, err = resolveTarget(ctx, dir); err != nil {
		return err
	}
	spec, err := build(dir)
	if err != nil {
		return err
	}

	digest := spec.Digest()
	switch {
	case *approved != "":
		if *approved != digest {
			return fmt.Errorf("approved digest does not match this session policy (approved %s, policy is %s) — the policy changed since it was shown; run `runanywhere sandbox preflight` again and re-approve", *approved, digest)
		}
	case spec.ZeroGrant():
		// Nothing a human could meaningfully approve: no network, no
		// secrets, no host state beyond a folder RunAnywhere creates.
		fmt.Fprintln(os.Stderr, "Zero-grant session (no network, no secrets, no host access) — starting without approval.")
	default:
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

	secretValues, err := session.ResolveSecrets(secrets.NewStore(), spec.AppID(), spec.EffectiveSecretNames())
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
	name, shell := args[0], session.ShellCommand(args[1:])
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

// cmdSandboxInstall installs packages into a running session via its
// runtime's package manager. The daemon enforces the policy: only a
// session approved with --registries may install mid-session.
func cmdSandboxInstall(ctx context.Context, args []string) error {
	if len(args) >= 2 && args[1] == "--" {
		args = append(args[:1], args[2:]...)
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: runanywhere sandbox install <name> <package...>")
	}
	name, pkgs := args[0], args[1:]
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	code, err := session.Install(ctx, root, name, pkgs, os.Stdout, os.Stderr)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCodeError{code}
	}
	return nil
}

const processUsage = `runanywhere sandbox process — long-running processes inside a session.

Usage:
  runanywhere sandbox process start <session> <process> [--ready-port N]
                                    [--autostart] -- <command...>
                                    start it, or start a known one again by name
  runanywhere sandbox process stop <session> <process>
  runanywhere sandbox process list <session> [--json]
  runanywhere sandbox process logs <session> <process> [-n lines]

A process is what an exec cannot be: it is meant to keep running. It gets a
name, its own log inside the guest, a status the guest is asked for, and an
off switch — and it stays out of the session's exec queue, so commands still
run against it. A session with a process running does not idle out.

The words after -- are one command's argv, not a line of shell source —
quoting survives, and shell syntax means asking for a shell:

  … process start work web -- uv run uvicorn app:app --port 8000
  … process start work web -- sh -c 'cd /app && exec ./serve.sh'

--ready-port N waits for the guest to be listening on N before reporting
success, so "start the server, then curl it" does not race the bind.

Starting a process the session already knows, by name and with no
command, restores what was recorded: its command line, its --ready-port
and its --autostart. Say --autostart=false to switch autostart off.

--autostart records it to start again on every boot of a --persist
environment, so "resume" brings the work back and not just the box.

It grants nothing: a process runs the commands an exec could already run,
under the policy the human already approved.
`

// cmdSandboxProcess dispatches the managed-process subcommands.
func cmdSandboxProcess(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, processUsage)
		return fmt.Errorf("missing process subcommand")
	}
	switch args[0] {
	case "start":
		return cmdProcessStart(ctx, args[1:])
	case "stop":
		return cmdProcessStop(ctx, args[1:])
	case "list", "ls":
		return cmdProcessList(ctx, args[1:])
	case "logs":
		return cmdProcessLogs(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Print(processUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, processUsage)
		return fmt.Errorf("unknown process subcommand %q", args[0])
	}
}

func cmdProcessStart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox process start", flag.ExitOnError)
	autostart := fs.Bool("autostart", false, "start this process again on every boot of a --persist environment (omit to keep what a restarted process was recorded with; --autostart=false switches it off)")
	readyPort := fs.Int("ready-port", 0, "guest port to wait for before reporting the process started (0 = don't wait)")
	// Everything after `--` is the command line; the flags come before it.
	var cmdWords []string
	for i, a := range args {
		if a == "--" {
			args, cmdWords = args[:i], args[i+1:]
			break
		}
	}
	if err := fs.Parse(argsAfterPositionals(args, 2)); err != nil {
		return err
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: runanywhere sandbox process start <session> <process> [--autostart] -- <command...>")
	}
	name, process := args[0], args[1]
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	statuses, err := session.StartProcess(ctx, root, name, process, session.ShellCommand(cmdWords), explicitBool(fs, "autostart", autostart), *readyPort)
	if err != nil {
		return err
	}
	printProcesses(statuses)
	fmt.Printf("\n  runanywhere sandbox process logs %s %s\n  runanywhere sandbox process stop %s %s\n",
		name, process, name, process)
	return nil
}

func cmdProcessStop(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: runanywhere sandbox process stop <session> <process>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	statuses, err := session.StopProcess(ctx, root, args[0], args[1])
	if err != nil {
		return err
	}
	printProcesses(statuses)
	return nil
}

func cmdProcessList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox process list", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	name, err := parseWithDir(fs, args, true)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox process list <session> [--json]: %w", err)
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	statuses, err := session.ListProcesses(ctx, root, name)
	if err != nil {
		return err
	}
	if *jsonOut {
		if statuses == nil {
			statuses = []session.ProcessStatus{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(statuses)
	}
	if len(statuses) == 0 {
		fmt.Printf("No processes in session %q.\n", name)
		return nil
	}
	printProcesses(statuses)
	return nil
}

func cmdProcessLogs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox process logs", flag.ExitOnError)
	n := fs.Int("n", 200, "trailing lines to show")
	if err := fs.Parse(argsAfterPositionals(args, 2)); err != nil {
		return err
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: runanywhere sandbox process logs <session> <process> [-n lines]")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	out, err := session.ProcessLogs(ctx, root, args[0], args[1], *n)
	if err != nil {
		return err
	}
	fmt.Print(out)
	if !strings.HasSuffix(out, "\n") {
		fmt.Println()
	}
	return nil
}

// explicitBool returns v only when the named bool flag was actually typed,
// and nil when it was left out.
//
// A bool flag conflates "absent" with "false", which is fine for a flag that
// only ever turns something on for one command. It is wrong for one that
// edits a stored setting: `process start work web` with no --autostart is a
// restart that means nothing about autostart, and passing its false through
// would silently un-arm a replay the human agreed to. flag.Visit walks only
// the flags that were set, which is the whole distinction.
func explicitBool(fs *flag.FlagSet, name string, v *bool) *bool {
	var set *bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = v
		}
	})
	return set
}

// argsAfterPositionals returns the flag arguments that follow n positional
// ones, so `process start work web --autostart` parses without the flag
// package stopping at the first positional.
func argsAfterPositionals(args []string, n int) []string {
	if len(args) <= n {
		return nil
	}
	return args[n:]
}

func printProcesses(statuses []session.ProcessStatus) {
	for _, p := range statuses {
		line := fmt.Sprintf("%-16s %-8s %s", p.Name, p.State, p.Command)
		if p.Autostart {
			line += "  (autostart)"
		}
		fmt.Println(line)
		fmt.Printf("%-16s log: %s\n", "", p.LogPath)
	}
}

func cmdSandboxLogs(args []string) error {
	fs := flag.NewFlagSet("sandbox logs", flag.ExitOnError)
	n := fs.Int("n", 200, "trailing lines to show (0 = all)")
	name, err := parseWithDir(fs, args, true)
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
		name := in.State.Spec.Name
		where := in.State.Spec.RepoDir
		if where == "" {
			where = "(scratch workspace)"
		}
		line := fmt.Sprintf("%-16s %-9s %s", name, in.Live, where)
		if in.Uptime != "" {
			line += "  up " + in.Uptime
		}
		for guest, host := range in.State.Forwards {
			line += fmt.Sprintf("  %s→%s", guest, host)
		}
		if in.State.Spec.Persist {
			line += "  persistent"
			if b := session.DiskBytes(root, name); b > 0 {
				line += " " + humanBytes(b)
			}
		}
		if n := len(in.State.Processes); n > 0 {
			line += fmt.Sprintf("  %d process(es)", n)
		}
		switch in.Live {
		case "dead":
			line += "  (stale — `runanywhere sandbox stop " + name + "` cleans up)"
		case "stopped", "paused":
			// Why it is off is the first question anyone asks of a box that
			// was supposed to be running something.
			if r := in.State.StopReason; r != "" {
				line += "  (stopped: " + r + ";"
			} else {
				line += "  ("
			}
			line += " `runanywhere sandbox resume " + name + "` to bring it back)"
		}
		fmt.Println(line)
	}
	return nil
}

// humanBytes formats a disk footprint for the list view.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for n/div >= unit && exp < 3 {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), "KMGT"[exp])
}

func cmdSandboxPause(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere sandbox pause <name>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	if _, err := session.Pause(root, args[0]); err != nil {
		return err
	}
	fmt.Printf("Session %q paused — nothing runs inside until `runanywhere sandbox resume %s`.\n", args[0], args[0])
	return nil
}

// cmdSandboxResume brings a session back whichever way it is parked: a
// paused guest is restarted, a stopped environment boots again and
// re-attaches to its disk. The policy comes from what the environment
// already recorded, so no approval flags are accepted (or needed) here.
func cmdSandboxResume(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere sandbox resume <name>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	st, err := session.Resume(ctx, session.ResumeOptions{
		Root:     root,
		Name:     args[0],
		Store:    secrets.NewStore(),
		Progress: os.Stderr,
	})
	if err != nil {
		return err
	}
	fmt.Printf("\nSession %q is ready.\n", args[0])
	for guest, host := range st.Forwards {
		fmt.Printf("  guest port %s → http://%s\n", guest, host)
	}
	return nil
}

// cmdSandboxDestroy is the only thing that deletes a persistent
// environment: its guest disk, its workspace, and its claim on the name.
func cmdSandboxDestroy(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere sandbox destroy <name>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	if err := session.Destroy(ctx, root, args[0]); err != nil {
		return err
	}
	fmt.Printf("Environment %q destroyed — its disk and workspace are gone.\n", args[0])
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
	st, loadErr := session.LoadState(root, args[0])
	if err := session.Stop(ctx, root, args[0]); err != nil {
		return err
	}
	if loadErr == nil && st.Spec.Persist {
		fmt.Printf("Environment %q stopped; its disk is kept — `runanywhere sandbox resume %s` brings it back, `runanywhere sandbox destroy %s` removes it.\n", args[0], args[0], args[0])
		return nil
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
