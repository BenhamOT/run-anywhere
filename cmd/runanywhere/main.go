// Command runanywhere is a local VM sandbox for running untrusted code:
// an AI agent (or a human) gets an ephemeral Linux VM on this machine
// with deny-by-default egress and no host filesystem access beyond what
// a human approved before anything executed.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"runanywhere/internal/egress"
	"runanywhere/internal/egress/registry"
	"runanywhere/internal/sandbox"
	"runanywhere/internal/sandbox/vz"

	"golang.org/x/term"
)

// version is stamped by the release workflow via
// -ldflags "-X main.version=…"; this default identifies local builds.
var version = "0.0.1-dev"

func init() {
	sandbox.Register("darwin", vz.New)
}

const usage = `runanywhere — a local VM sandbox for running untrusted code.

Gives an AI agent (or you) an ephemeral Linux VM on this machine: network
denied by default except an approved allowlist, no host filesystem access
beyond an approved directory, secrets injected from the OS keychain as
env vars only. Anything a session grants is approved by a human before it
boots; zero-grant sessions (no dir, network, registries, packages,
secrets, or ports) start without the ceremony.

Usage:
  runanywhere sandbox <subcommand>   persistent sandbox sessions: boot a VM
                                     once, exec in it repeatedly — preflight,
                                     start, exec, install, logs, list, stop
                                     (see "runanywhere sandbox help")
  runanywhere mcp [--log-file PATH]  serve the sandbox tools over MCP (stdio)
                                     for Claude Code, Claude Desktop, et al.
  runanywhere secret <subcommand>    store secrets in the OS keychain for
                                     sessions to inject by name (see
                                     "runanywhere secret help")
  runanywhere selftest               boot a sandbox VM and verify exec + the
                                     egress policy end to end
  runanywhere version

Approval is deliberate: there is no flag that skips it. Interactive
starts prompt on a real terminal; agents use sandbox preflight → a human
approves in their conversation → sandbox start --approved=<digest>.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "sandbox":
		err = cmdSandbox(ctx, os.Args[2:])
	case "sandbox-daemon":
		err = cmdSandboxDaemon(ctx, os.Args[2:])
	case "mcp":
		err = cmdMCP(ctx, os.Args[2:])
	case "secret":
		err = cmdSecret(ctx, os.Args[2:])
	case "selftest":
		err = cmdSelftest(ctx)
	case "debugvm":
		err = cmdDebugVM(ctx, os.Args[2:])
	case "version":
		fmt.Println("runanywhere", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		// A guest command's exit status passes through verbatim so
		// `sandbox exec` is scriptable.
		var ec exitCodeError
		if errors.As(err, &ec) {
			os.Exit(ec.code)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// cmdSelftest exercises the sandbox backend end to end with no app: boot,
// exec, mount check, teardown. It is the acceptance test for the backend
// itself. First run downloads the guest base image (~600 MB, cached).
func cmdSelftest(ctx context.Context) error {
	backend, err := sandbox.ForHost()
	if err != nil {
		return err
	}
	if err := backend.Available(ctx); err != nil {
		return err
	}

	repoDir, err := os.MkdirTemp("", "runanywhere-selftest-repo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(repoDir)
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello from the host\n"), 0o644); err != nil {
		return err
	}

	fmt.Printf("Backend: %s — creating sandbox…\n", backend.Name())
	inst, err := backend.Create(ctx, sandbox.Spec{
		AppName: "selftest",
		RepoDir: repoDir,
		Network: sandbox.NetworkPolicy{AllowHosts: []string{"example.com"}},
	})
	if err != nil {
		return err
	}
	defer inst.Close(context.WithoutCancel(ctx))

	// Phase 1: basic exec + repo mount, during the permissive
	// provision phase.
	code, err := inst.Exec(ctx, sandbox.Command{
		Shell:  "uname -a && head -2 /etc/os-release && echo repo says: $(cat hello.txt)",
		Phase:  sandbox.PhaseProvision,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("selftest command exited with status %d", code)
	}

	// Phase 2: network policy. The provision phase reaches anywhere; the
	// run phase must reach only the allowlist (example.com here).
	curl := func(url string, phase sandbox.Phase) (int, error) {
		return inst.Exec(ctx, sandbox.Command{
			Shell:  fmt.Sprintf("curl -sS -m 10 -o /dev/null %s", url),
			Phase:  phase,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		})
	}
	if code, err := curl("https://www.google.com", sandbox.PhaseProvision); err != nil || code != 0 {
		return fmt.Errorf("provision-phase egress to google.com should work (status %d, err %v)", code, err)
	}
	fmt.Println("Provision phase: open egress OK.")
	if code, err := curl("https://example.com", sandbox.PhaseRun); err != nil || code != 0 {
		inst.Exec(ctx, sandbox.Command{
			Shell:  "sudo -n nft list ruleset; resolvectl dns 2>&1 | head -3; curl -v -m 8 -o /dev/null https://example.com 2>&1 | tail -8",
			Stdout: os.Stdout, Stderr: os.Stderr,
		})
		return fmt.Errorf("run-phase egress to allowlisted example.com should work (status %d, err %v)", code, err)
	}
	fmt.Println("Run phase: allowlisted host reachable.")
	if code, err := curl("https://www.google.com", sandbox.PhaseRun); err != nil || code == 0 {
		return fmt.Errorf("run-phase egress to google.com should be BLOCKED (status %d, err %v)", code, err)
	}
	fmt.Println("Run phase: non-allowlisted host blocked.")

	if err := selftestRegistryScope(ctx, backend); err != nil {
		return err
	}

	if err := selftestPersistence(ctx, backend); err != nil {
		return err
	}

	fmt.Println("Selftest passed: VM booted, repo mounted, exec + network policy + persistence verified.")
	return nil
}

// selftestPersistence proves a durable environment: state written to the
// guest's OWN disk survives a stop and is there again after a re-attach,
// and the box can be paused and resumed without a reboot.
//
// The marker deliberately goes in the guest's home directory rather than
// /app — /app is a host mount, so writing there would prove nothing about
// the disk.
func selftestPersistence(ctx context.Context, backend sandbox.Backend) error {
	repoDir, err := os.MkdirTemp("", "runanywhere-selftest-persist-repo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(repoDir)
	stateDir, err := os.MkdirTemp("", "runanywhere-selftest-persist-vm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stateDir)

	spec := sandbox.Spec{
		AppName:  "selftest-persist",
		RepoDir:  repoDir,
		StateDir: stateDir,
	}

	fmt.Println("Persistence: creating a durable environment…")
	inst, err := backend.Create(ctx, spec)
	if err != nil {
		return err
	}
	exec := func(inst sandbox.Instance, shell string) (int, error) {
		return inst.Exec(ctx, sandbox.Command{
			Shell: shell, Phase: sandbox.PhaseRun,
			Stdout: os.Stdout, Stderr: os.Stderr,
		})
	}

	// Pause and resume before anything else: a suspended guest must come
	// back with its SSH control channel intact, not need a reboot.
	if err := inst.Pause(ctx); err != nil {
		inst.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("pausing the environment: %w", err)
	}
	if err := inst.Resume(ctx); err != nil {
		inst.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("resuming the environment: %w", err)
	}
	if code, err := exec(inst, "true"); err != nil || code != 0 {
		inst.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("exec after pause/resume should work (status %d, err %v)", code, err)
	}
	fmt.Println("Persistence: pause + resume kept the guest usable.")

	if code, err := exec(inst, "echo durable > $HOME/marker.txt && sync"); err != nil || code != 0 {
		inst.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("writing the marker to the guest disk failed (status %d, err %v)", code, err)
	}
	if err := inst.Close(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("stopping the environment: %w", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "disk.img")); err != nil {
		return fmt.Errorf("a persistent instance must keep its disk after Close: %w", err)
	}
	fmt.Println("Persistence: environment stopped, disk kept.")

	fmt.Println("Persistence: re-attaching…")
	again, err := backend.Create(ctx, spec)
	if err != nil {
		return fmt.Errorf("re-attaching to the environment: %w", err)
	}
	defer again.Close(context.WithoutCancel(ctx))
	if code, err := exec(again, "grep -qx durable $HOME/marker.txt"); err != nil || code != 0 {
		return fmt.Errorf("guest-disk state did not survive the stop (status %d, err %v)", code, err)
	}
	fmt.Println("Persistence: guest-disk state survived a stop and re-attach.")
	return nil
}

// selftestRegistryScope proves that a registries-approved session is
// confined to its package registries rather than running unfirewalled.
// It needs its own instance: the run-phase lockdown is one-way, so the
// policy cannot be changed on the sandbox the caller already locked down.
func selftestRegistryScope(ctx context.Context, backend sandbox.Backend) error {
	repoDir, err := os.MkdirTemp("", "runanywhere-selftest-reg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(repoDir)

	fmt.Println("Registry scope: creating a second sandbox…")
	inst, err := backend.Create(ctx, sandbox.Spec{
		AppName: "selftest-registries",
		RepoDir: repoDir,
		Network: sandbox.NetworkPolicy{
			// Deliberately no AllowHosts: the ONLY egress this session
			// was approved for is its package registries.
			AllowRegistries: true,
			RegistryHosts:   registry.HostNames("pip"),
			ProvisionHosts:  registry.Provision().Hosts(),
		},
	})
	if err != nil {
		return err
	}
	defer inst.Close(context.WithoutCancel(ctx))

	exec := func(shell string, phase sandbox.Phase) (int, error) {
		return inst.Exec(ctx, sandbox.Command{
			Shell: shell, Phase: phase,
			Stdout: os.Stdout, Stderr: os.Stderr,
		})
	}
	run := func(shell string) (int, error) { return exec(shell, sandbox.PhaseRun) }

	// Bootstrap pip in the provision phase, before the lockdown latches.
	// This is what the session daemon does for a pip runtime, and it is
	// the step that needs the apt mirrors in ProvisionHosts rather than
	// any registry host.
	if code, err := exec(`command -v pip3 >/dev/null 2>&1 || (sudo apt-get update -q && sudo apt-get install -y -q python3-pip)`, sandbox.PhaseProvision); err != nil || code != 0 {
		return fmt.Errorf("provision-phase pip bootstrap failed (status %d, err %v)", code, err)
	}

	// This first run-phase command triggers the lockdown, which is the
	// behaviour under test: before this change a registries session never
	// firewalled at all.
	if code, err := run("curl -sS -m 15 -o /dev/null https://pypi.org"); err != nil || code != 0 {
		inst.Exec(ctx, sandbox.Command{
			Shell:  "sudo -n nft list ruleset | head -20",
			Phase:  sandbox.PhaseRun,
			Stdout: os.Stdout, Stderr: os.Stderr,
		})
		return fmt.Errorf("registries session should reach pypi.org (status %d, err %v)", code, err)
	}
	fmt.Println("Registry scope: approved registry reachable.")

	if code, err := run("curl -sS -m 10 -o /dev/null https://www.google.com"); err != nil || code == 0 {
		return fmt.Errorf("registries session must NOT reach google.com — that is the all-egress bug this closes (status %d, err %v)", code, err)
	}
	fmt.Println("Registry scope: non-registry host blocked (registries no longer means all egress).")

	// No pipe here: a pipeline would report the last stage's status and
	// silently pass even when pip is missing or the install fails.
	if code, err := run("pip3 install --user --break-system-packages requests"); err != nil || code != 0 {
		return fmt.Errorf("a registries session should still be able to install (status %d, err %v)", code, err)
	}
	fmt.Println("Registry scope: pip install works under the scoped policy.")
	return nil
}

// cmdDebugVM (hidden, development only) boots a sandbox around a local
// dir and executes stdin lines in it one at a time, printing exit codes.
// A line of the form ":firewall host1,host2" applies the egress policy
// script the way the run phase would.
func cmdDebugVM(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: runanywhere debugvm <dir>")
	}
	repoDir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	backend, err := sandbox.ForHost()
	if err != nil {
		return err
	}
	inst, err := backend.Create(ctx, sandbox.Spec{AppName: "debugvm", RepoDir: repoDir})
	if err != nil {
		return err
	}
	defer inst.Close(context.WithoutCancel(ctx))

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		shell := line
		if rest, ok := strings.CutPrefix(line, ":firewall "); ok {
			policy, err := egress.NewPolicy(strings.Split(rest, ","))
			if err != nil {
				fmt.Printf("### bad policy: %v\n", err)
				continue
			}
			script, err := vz.DebugFirewallScript(policy)
			if err != nil {
				fmt.Printf("### %v\n", err)
				continue
			}
			shell = "sudo -n sh -c '" + strings.ReplaceAll(script, "'", `'\''`) + "'"
			fmt.Println("### applying firewall policy")
		}
		code, err := inst.Exec(ctx, sandbox.Command{
			Shell:  shell,
			Phase:  sandbox.PhaseProvision, // never trigger the automatic policy
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		})
		fmt.Printf("### exit=%d err=%v\n", code, err)
	}
	return sc.Err()
}

// confirm is the human approval gate. It requires a real terminal:
// piped input is not consent, and an agent driving this binary must move
// approval into its own conversation via `sandbox preflight` +
// `sandbox start --approved` rather than answering the prompt itself.
func confirm(prompt string) (bool, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false, fmt.Errorf("approval needs an interactive terminal, and stdin is not one.\n" +
			"If an AI agent is driving this: run `runanywhere sandbox preflight … --json`, show the\n" +
			"summary to the human, and once they approve re-run start with --approved=<digest>")
	}
	fmt.Print(prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false, err
	}
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes", nil
}
