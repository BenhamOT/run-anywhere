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
	"time"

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
  runanywhere sandbox update <name> [policy flags] [--dry-run] [--approved=DIGEST]
                                    change the policy of a box that already
                                    exists, re-approve it, and restart it
                                    under the new one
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
  runanywhere sandbox process restart <session> <process> (pick up changed code)
  runanywhere sandbox process edit <session> <process> [--autostart[=false]]
                                    [--ready-port N] [-- <command...>]
  runanywhere sandbox process list <session> [--json]
  runanywhere sandbox process logs <session> <process> [-n lines]

A process gets a name, its own log inside the guest, a status the guest is
asked for, and an off switch. It never sits in the exec queue, and a session
with one running does not idle out. --ready-port waits for it to listen
before returning; --autostart runs it again on every boot of a --persist
environment. It grants nothing an exec did not already: same
policy, same egress, same secrets, same mount.

Code inside the box changes while it runs — a file written to /app, a package
installed, a command edited — and none of that reaches a server that is
already up. "process restart" is the apply step; "process edit" changes what
the process is (its command, its readiness port, its autostart) without
touching what is currently running.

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

On "sandbox update" the same flags mean something narrower: only the ones you
type change, and everything you leave out stays exactly as the box has it —
an edit must not revoke a grant by omission. A repeatable flag replaces the
whole list it names, so "--pkg=" (empty) is how you ask for none, and --repo
moves the mounted directory (the positional argument there is the session's
name). An update always needs approval, even one that only takes reach away,
because the box it restarts is carrying everything written under the old
policy into the new one.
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
	case "update":
		return cmdSandboxUpdate(ctx, args[1:])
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

// specFlagSet is the session policy flags registered on one FlagSet, plus
// both ways of turning them into a Spec: build for a session that does not
// exist yet, and apply for an edit of one that does.
//
// The two differ in what an untyped flag means, which is the whole reason
// this is a struct rather than a closure. On `start` an untyped flag is its
// default, because there is nothing else it could be. On `update` an untyped
// flag must mean "leave this alone": a policy edit that silently reset every
// grant the operator did not re-type would revoke things by omission, and the
// omission is invisible on the approval screen precisely because nothing
// asked for it. So apply consults flag.Visit — the same distinction
// explicitBool draws for one bool, drawn once for the whole policy.
type specFlagSet struct {
	fs         *flag.FlagSet
	name       *string
	allow      *string
	registries *bool
	runtime    *string
	pkgs       *stringList
	idle       *time.Duration
	maxAge     *time.Duration
	forwards   *intList
	secrets    *stringList
	caps       *stringList
	persist    *bool
	setenv     *stringList
}

// specFlags registers the session policy flags on fs.
func specFlags(fs *flag.FlagSet) *specFlagSet {
	// new(), not &stringList{}: a composite literal is an EMPTY slice, and an
	// empty slice is not a nil one. The digest is JSON, where that is the
	// difference between `[]` and `null`, so a spec that never used a list flag
	// would digest differently from the same policy built in code — and the
	// printed start command would refuse its own --approved value.
	sf := &specFlagSet{
		fs:         fs,
		pkgs:       new(stringList),
		forwards:   new(intList),
		secrets:    new(stringList),
		caps:       new(stringList),
		setenv:     new(stringList),
		name:       fs.String("name", "work", "session name"),
		allow:      fs.String("allow", "", "comma-separated egress allowlist"),
		registries: fs.Bool("registries", false, "let the session reach its runtime's package registries at any time, so installs work mid-session (the deny-by-default firewall stays on; see the approval screen for the exact hosts)"),
		runtime:    fs.String("runtime", "", "toolchain to provision before any command runs (python3, python+uv, node, go, rust, ruby, bash)"),
		idle:       fs.Duration("idle", session.DefaultIdle, "idle shutdown timeout (0 disables)"),
		maxAge:     fs.Duration("max-age", 0, "hard lifetime cap regardless of activity (0 = none)"),
		persist:    fs.Bool("persist", false, "keep the environment's disk when it stops, so `sandbox resume` re-attaches to the same box (part of the digest; removed by `sandbox destroy`)"),
	}
	fs.Var(sf.pkgs, "pkg", "package to install with the runtime's package manager at session start (repeatable; part of the approval digest; --pkg= on an update means none)")
	fs.Var(sf.forwards, "forward", "guest port to forward to localhost (repeatable; --forward= on an update means none)")
	fs.Var(sf.secrets, "secret", "secret name to inject from keychain/env (repeatable; --secret= on an update means none)")
	fs.Var(sf.caps, "capability", "named agent capability to grant, e.g. email-gmail (scoped egress + secrets; repeatable; part of the digest; --capability= on an update means none)")
	fs.Var(sf.setenv, "setenv", "K=V env for every command, $-expanded in the guest (repeatable; --setenv= on an update means none)")
	return sf
}

// typed reports which of these flags the caller actually wrote.
func (sf *specFlagSet) typed() map[string]bool {
	set := map[string]bool{}
	sf.fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

// resolveDir turns a positional dir argument into the absolute path a spec
// records.
func resolveDir(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory — sessions run on a local checkout (or omit <dir> for a scratch workspace)", dir)
	}
	return abs, nil
}

// build makes a fresh spec from the flags plus the dir argument.
func (sf *specFlagSet) build(dir string) (session.Spec, error) {
	abs, err := resolveDir(dir)
	if err != nil {
		return session.Spec{}, err
	}
	spec := session.Spec{
		Name:            *sf.name,
		RepoDir:         abs,
		Runtime:         *sf.runtime,
		Packages:        *sf.pkgs,
		AllowRegistries: *sf.registries,
		Capabilities:    *sf.caps,
		Persist:         *sf.persist,
		ForwardPorts:    *sf.forwards,
		SecretNames:     *sf.secrets,
		MaxAgeSeconds:   int(sf.maxAge.Seconds()),
	}
	spec.AllowHosts = splitHosts(*sf.allow)
	if spec.SetEnv, err = parseSetEnv(*sf.setenv); err != nil {
		return session.Spec{}, err
	}
	spec.IdleSeconds = idleSeconds(*sf.idle)
	return spec, spec.Validate()
}

// apply edits base with only the flags that were typed, and returns the
// resulting policy. The name is base's: a session cannot be renamed, because
// its name is how everything — the state dir, the socket, the disk — finds it.
func (sf *specFlagSet) apply(base session.Spec) (session.Spec, error) {
	t := sf.typed()
	if t["name"] {
		return session.Spec{}, fmt.Errorf("a session cannot be renamed — `sandbox update <name>` takes the name as its argument, and --name would only be a second answer to the same question")
	}
	out := base
	if t["allow"] {
		out.AllowHosts = splitHosts(*sf.allow)
	}
	if t["registries"] {
		out.AllowRegistries = *sf.registries
	}
	if t["runtime"] {
		out.Runtime = *sf.runtime
	}
	if t["pkg"] {
		out.Packages = *sf.pkgs
	}
	if t["capability"] {
		out.Capabilities = *sf.caps
	}
	if t["persist"] {
		out.Persist = *sf.persist
	}
	if t["forward"] {
		out.ForwardPorts = *sf.forwards
	}
	if t["secret"] {
		out.SecretNames = *sf.secrets
	}
	if t["setenv"] {
		env, err := parseSetEnv(*sf.setenv)
		if err != nil {
			return session.Spec{}, err
		}
		out.SetEnv = env
	}
	if t["idle"] {
		out.IdleSeconds = idleSeconds(*sf.idle)
	}
	if t["max-age"] {
		out.MaxAgeSeconds = int(sf.maxAge.Seconds())
	}
	return out, out.Validate()
}

func splitHosts(allow string) []string {
	var hosts []string
	for _, h := range strings.Split(allow, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func parseSetEnv(kvs []string) (map[string]string, error) {
	if len(kvs) == 0 {
		return nil, nil
	}
	env := map[string]string{}
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("--setenv wants K=V, got %q", kv)
		}
		env[k] = v
	}
	return env, nil
}

// idleSeconds maps the flag's duration onto the spec's encoding, where 0
// means "the default" and negative means "no timeout".
func idleSeconds(d time.Duration) int {
	if d == 0 {
		return -1
	}
	return int(d.Seconds())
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
	sf := specFlags(fs)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	dir, err := parseWithDir(fs, args, false)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox preflight [flags] [<dir | github-url>]: %w", err)
	}
	if dir, err = resolveTarget(ctx, dir); err != nil {
		return err
	}
	spec, err := sf.build(dir)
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
	sf := specFlags(fs)
	approved := fs.String("approved", "", "digest from `sandbox preflight`, standing in for the interactive prompt")
	jsonOut := fs.Bool("json", false, "emit the session state as JSON once ready")
	dir, err := parseWithDir(fs, args, false)
	if err != nil {
		return fmt.Errorf("usage: runanywhere sandbox start [flags] [<dir | github-url>]: %w", err)
	}
	if dir, err = resolveTarget(ctx, dir); err != nil {
		return err
	}
	spec, err := sf.build(dir)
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

// sessionUpdate is the JSON counterpart of Spec.RenderUpdate — the same
// facts, plus the transition digest `update --approved` checks.
type sessionUpdate struct {
	Session string       `json:"session"`
	From    session.Spec `json:"from"`
	To      session.Spec `json:"to"`
	// Changes is the diff a human is really approving; empty means the
	// policy is unchanged and there is nothing to do.
	Changes []session.SpecChange `json:"changes"`
	// Widens says whether any change gives the box reach it did not have.
	Widens bool `json:"widens"`
	// Digest is the transition digest, not a policy digest: it pins which box
	// is moving and where from, so an approval cannot be replayed elsewhere.
	Digest  string `json:"digest"`
	Summary string `json:"summary"`
	// UpdateCommand applies exactly the update just described.
	UpdateCommand string `json:"update_command"`
}

// makeSessionUpdate renders an update's approval summary, its transition
// digest, and the command that performs exactly the update just described.
//
// The command is a DELTA — only the flags that move — which is safe here in a
// way it would not be for `start`, because the transition digest folds in the
// digest of the policy being moved from. If the box changes under this command
// between being printed and being run, the delta would produce a different
// policy, and that is precisely what the digest then refuses.
//
// The rule from makeSessionPreflight still applies within that: every flag
// that can change what the summary says or what the digest covers has to be
// here, or the printed command performs a different update than the one that
// was approved.
func makeSessionUpdate(prev, next session.Spec, procs []session.ManagedProcess) sessionUpdate {
	argv := []string{"runanywhere", "sandbox", "update", next.Name}
	add := func(words ...string) { argv = append(argv, words...) }
	// An emitted flag replaces; an omitted one leaves the field alone. So a
	// field is emitted when it differs from what the box has now, and a field
	// that has become empty is emitted in the clearing form (`--flag=`) rather
	// than omitted, which would leave the old value in place.
	setOrClear := func(flag string, values []string, changed bool) {
		if !changed {
			return
		}
		if len(values) == 0 {
			add(flag + "=")
			return
		}
		for _, v := range values {
			add(flag, v)
		}
	}
	if !equalStrings(prev.AllowHosts, next.AllowHosts) {
		// --allow takes one comma-separated value, so the empty string is
		// already its clearing form.
		add("--allow", strings.Join(next.AllowHosts, ","))
	}
	if prev.AllowRegistries != next.AllowRegistries {
		add("--registries=" + strconv.FormatBool(next.AllowRegistries))
	}
	if prev.Runtime != next.Runtime {
		add("--runtime", next.Runtime)
	}
	setOrClear("--pkg", next.Packages, !equalStrings(prev.Packages, next.Packages))
	setOrClear("--capability", next.Capabilities, !equalStrings(prev.Capabilities, next.Capabilities))
	if prev.Persist != next.Persist {
		add("--persist=" + strconv.FormatBool(next.Persist))
	}
	setOrClear("--forward", portWords(next.ForwardPorts), !equalInts(prev.ForwardPorts, next.ForwardPorts))
	setOrClear("--secret", next.SecretNames, !equalStrings(prev.SecretNames, next.SecretNames))
	if !equalEnv(prev.SetEnv, next.SetEnv) {
		if len(next.SetEnv) == 0 {
			add("--setenv=")
		} else {
			// Sorted, for the same reason makeSessionPreflight sorts: a command
			// that reshuffles between two runs reads as a policy that moved.
			for _, k := range sortedKeys(next.SetEnv) {
				add("--setenv", k+"="+next.SetEnv[k])
			}
		}
	}
	if prev.RepoDir != next.RepoDir {
		add("--repo", next.RepoDir)
	}
	// The lifecycle knobs grant nothing and stay out of the policy digest, but
	// they are on the approval screen and inside the transition digest's `to`
	// policy, so they belong here too.
	if prev.Idle() != next.Idle() {
		add("--idle", next.Idle().String())
	}
	if prev.MaxAge() != next.MaxAge() {
		add("--max-age", next.MaxAge().String())
	}
	add("--approved=" + next.UpdateDigest(prev))

	changes := session.DiffSpecs(prev, next)
	return sessionUpdate{
		Session:       next.Name,
		From:          prev,
		To:            next,
		Changes:       changes,
		Widens:        session.Widens(changes),
		Digest:        next.UpdateDigest(prev),
		Summary:       next.RenderUpdate(prev, procs),
		UpdateCommand: session.ShellCommand(argv),
	}
}

// portWords renders forwarded ports as flag arguments.
func portWords(ports []int) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalEnv(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// cmdSandboxUpdate edits the policy of a box that already exists, and
// restarts it under the new one.
//
// Only the flags that are typed change; everything else stays as the box has
// it. That is the opposite of `start`, where an untyped flag is its default,
// and it is deliberate: an edit that reset unmentioned grants would revoke by
// omission, and an omission is the one thing an approval screen cannot show.
func cmdSandboxUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox update", flag.ExitOnError)
	sf := specFlags(fs)
	repo := fs.String("repo", "", "change the host directory mounted at /app (empty string drops to a private scratch workspace)")
	approved := fs.String("approved", "", "transition digest from `sandbox update --dry-run`, standing in for the interactive prompt")
	dryRun := fs.Bool("dry-run", false, "show the change, the resulting policy and the approval digest; update nothing")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: runanywhere sandbox update <name> [policy flags] [--dry-run] [--approved=DIGEST]")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q — a policy change is flags only, and the repo dir moves with --repo", fs.Arg(0))
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	st, err := session.LoadState(root, name)
	if os.IsNotExist(err) {
		return fmt.Errorf("no session named %q — `runanywhere sandbox list` shows what exists, `sandbox start` creates one", name)
	}
	if err != nil {
		return err
	}

	next, err := sf.apply(st.Spec)
	if err != nil {
		return err
	}
	// --repo is update-only: `start` takes the dir as a positional, but here
	// the positional is the session's name, and two positionals would be one
	// ambiguity too many.
	var repoTyped bool
	fs.Visit(func(f *flag.Flag) { repoTyped = repoTyped || f.Name == "repo" })
	if repoTyped {
		resolved, err := resolveTarget(ctx, *repo)
		if err != nil {
			return err
		}
		next.RepoDir = resolved
		if err := next.Validate(); err != nil {
			return err
		}
	}

	// Before anything is rendered: an edit that cannot happen must not reach a
	// human as a summary, least of all one whose "disk is kept" line is the
	// very thing the edit would falsify.
	if err := session.CheckUpdatable(st, next); err != nil {
		return err
	}

	up := makeSessionUpdate(st.Spec, next, st.Processes)
	if *jsonOut && *dryRun {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(up)
	}
	if len(up.Changes) == 0 {
		// Restarting a box to apply nothing is not what anyone asked for, and
		// an update that silently did it would be indistinguishable from one
		// whose flags did not land.
		fmt.Printf("Session %q already has this policy — nothing to update.\n", name)
		return nil
	}
	if *dryRun {
		fmt.Println()
		fmt.Print(up.Summary)
		fmt.Println()
		fmt.Printf("Update digest  %s\n\n", up.Digest)
		fmt.Println("Nothing was changed. After a human approves the summary above:")
		fmt.Printf("\n  %s\n", up.UpdateCommand)
		return nil
	}

	switch {
	case *approved != "":
		if *approved != up.Digest {
			return fmt.Errorf("approved digest does not match this update (approved %s, this update is %s) — either the policy or the session it applies to changed since it was shown; run `runanywhere sandbox update %s --dry-run` again and re-approve", *approved, up.Digest, name)
		}
	default:
		fmt.Println()
		fmt.Print(up.Summary)
		fmt.Println()
		ok, err := confirm("Approve this policy change and restart the box? [y/N] ")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("Aborted; nothing was changed and nothing was restarted.")
			return nil
		}
	}

	secretValues, err := session.ResolveSecrets(secrets.NewStore(), next.AppID(), next.EffectiveSecretNames())
	if err != nil {
		return err
	}
	updated, err := session.Update(ctx, session.UpdateOptions{
		Root:         root,
		Spec:         next,
		SecretValues: secretValues,
		Progress:     os.Stderr,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(updated)
	}
	fmt.Printf("\nSession %q updated and running under the new policy.\n", name)
	for guest, host := range updated.Forwards {
		fmt.Printf("  guest port %s → http://%s\n", guest, host)
	}
	if len(updated.Processes) > 0 {
		fmt.Printf("\n  runanywhere sandbox process list %s\n", name)
	}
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
environment, so "resume" brings the work back and not just the box. That is
the one process setting a human has to agree to: switching it ON for a
persistent environment needs --confirm-autostart, because it is
agent-authored code running unattended on every boot. Everything else here —
a command, a port, switching autostart back off — needs nothing, and neither
does any process on a session that keeps no disk.

  … process edit work web --ready-port 9000 -- uv run uvicorn app:app --port 9000
  … process restart work web

An edit changes the record and leaves the running process alone; a restart is
what applies it. Restart is also how you pick up a change to the code itself:
files written into /app, or a dependency installed with "sandbox install",
are invisible to a server that started before them.

Beyond that a process grants nothing: it runs the commands an exec could
already run, under the policy the human already approved.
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
	case "restart":
		return cmdProcessRestart(ctx, args[1:])
	case "edit":
		return cmdProcessEdit(ctx, args[1:])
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

// splitCommandWords peels the argv after `--` off a process subcommand's
// arguments, leaving the flags and positionals behind.
func splitCommandWords(args []string) (rest, cmdWords []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// processOptionFlags registers the flags that describe a managed process, for
// the two subcommands that write its record.
func processOptionFlags(fs *flag.FlagSet, clearable bool) (autostart *bool, readyPort *int, confirm *bool) {
	autostart = fs.Bool("autostart", false, "start this process again on every boot of a --persist environment (omit to keep what the process was recorded with; --autostart=false switches it off)")
	help := "guest port to wait for before reporting the process started (0 = don't wait)"
	if clearable {
		help = "guest port to wait for before reporting the process started (omit to keep what was recorded; -1 removes the wait)"
	}
	readyPort = fs.Int("ready-port", 0, help)
	confirm = fs.Bool("confirm-autostart", false, "the human approved this process running unattended on every boot of this persistent environment — required only to switch autostart ON there")
	return autostart, readyPort, confirm
}

func cmdProcessStart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox process start", flag.ExitOnError)
	autostart, readyPort, confirm := processOptionFlags(fs, false)
	// Everything after `--` is the command line; the flags come before it.
	args, cmdWords := splitCommandWords(args)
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
	statuses, err := session.StartProcess(ctx, root, name, process, session.ProcessOptions{
		Command:          session.ShellCommand(cmdWords),
		Autostart:        explicitBool(fs, "autostart", autostart),
		ReadyPort:        *readyPort,
		ConfirmAutostart: *confirm,
	})
	if err != nil {
		return err
	}
	printProcesses(statuses)
	fmt.Printf("\n  runanywhere sandbox process logs %s %s\n  runanywhere sandbox process stop %s %s\n",
		name, process, name, process)
	return nil
}

// cmdProcessEdit changes what a process is without touching what is running:
// its command line, its readiness port, its autostart setting. `process
// restart` is what makes an edit take effect.
func cmdProcessEdit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sandbox process edit", flag.ExitOnError)
	autostart, readyPort, confirm := processOptionFlags(fs, true)
	args, cmdWords := splitCommandWords(args)
	if err := fs.Parse(argsAfterPositionals(args, 2)); err != nil {
		return err
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: runanywhere sandbox process edit <session> <process> [--autostart[=false]] [--ready-port N] [-- <command...>]")
	}
	name, process := args[0], args[1]
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	statuses, err := session.EditProcess(ctx, root, name, process, session.ProcessOptions{
		Command:          session.ShellCommand(cmdWords),
		Autostart:        explicitBool(fs, "autostart", autostart),
		ReadyPort:        *readyPort,
		ConfirmAutostart: *confirm,
	})
	if err != nil {
		return err
	}
	printProcesses(statuses)
	// An edit is the record; the thing in the guest is still what it was. Say
	// so, because a caller who assumed otherwise would go looking for a bug in
	// the change they just made.
	for _, p := range statuses {
		if p.State == session.ProcRunning {
			fmt.Printf("\n%s is still running the previous command — apply the change with:\n  runanywhere sandbox process restart %s %s\n",
				p.Name, name, process)
		}
	}
	return nil
}

// cmdProcessRestart is the apply step for anything that changed inside the box
// — a file written to /app, an edited command, a newly installed package —
// none of which reaches a server that is already running.
func cmdProcessRestart(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: runanywhere sandbox process restart <session> <process>")
	}
	root, err := session.DefaultRoot()
	if err != nil {
		return err
	}
	statuses, err := session.RestartProcess(ctx, root, args[0], args[1])
	if err != nil {
		return err
	}
	printProcesses(statuses)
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
			// A session with no disk is only ever found stopped in one
			// situation: an update took it down and did not get it back up.
			// Pointing that one at `resume` would be pointing it at an error,
			// since there is no disk to resume — the way out is to finish the
			// update or clear the session.
			if in.State.Status == session.StatusStopped && !in.State.Spec.Persist {
				line += " `runanywhere sandbox update " + name + " …` to finish the change," +
					" or `sandbox stop " + name + "` to clear it)"
			} else {
				line += " `runanywhere sandbox resume " + name + "` to bring it back)"
			}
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

// A repeatable flag with an empty value means "none": `--pkg=` is how an
// update says the list should be empty, which a repeatable flag has no other
// way to express (leaving it out means "don't touch it" — see
// specFlagSet.apply). Clearing sets the slice back to nil rather than to an
// empty one, because a nil and an empty slice marshal differently and the
// digest is JSON: a policy with no packages must digest the same however it
// came to have none.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error {
	if v == "" {
		*l = nil
		return nil
	}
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
	if v == "" {
		*l = nil
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return err
	}
	*l = append(*l, n)
	return nil
}
