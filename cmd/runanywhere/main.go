// Command runanywhere is a local sandbox for running untrusted code: an AI
// agent (or a human) gets an ephemeral Linux environment on this machine —
// a VM on macOS, a rootless container on Linux — with deny-by-default
// egress and no host filesystem access beyond what a human approved before
// anything executed.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"runanywhere/internal/egress"
	"runanywhere/internal/egress/registry"
	"runanywhere/internal/sandbox"
	"runanywhere/internal/sandbox/linuxns"
	"runanywhere/internal/sandbox/vz"

	"golang.org/x/term"
)

// version is stamped by the release workflow via
// -ldflags "-X main.version=…"; this default identifies local builds.
var version = "0.0.1-dev"

func init() {
	sandbox.Register("darwin", vz.New)
	sandbox.Register("linux", linuxns.New)
}

const usage = `runanywhere — a local sandbox for running untrusted code.

Gives an AI agent (or you) an ephemeral Linux environment on this machine —
a VM on macOS, a rootless container on Linux — with network denied by
default except an approved allowlist, no host filesystem access beyond an
approved directory, and secrets injected from the OS keychain as env vars
only. Anything a session grants is approved by a human before it
boots; zero-grant sessions (no dir, network, registries, packages,
secrets, or ports) start without the ceremony.

Usage:
  runanywhere sandbox <subcommand>   persistent sandbox sessions: boot one
                                     sandbox, exec in it repeatedly —
                                     preflight, start, exec, install, logs,
                                     list, update, stop
                                     (see "runanywhere sandbox help")
  runanywhere mcp [--log-file PATH]  serve the sandbox tools over MCP (stdio)
                                     for Claude Code, Claude Desktop, et al.
  runanywhere ui                     the human's window: a loopback-only web
                                     UI listing every sandbox, its approved
                                     policy, and lifecycle controls. It can
                                     see and stop boxes but cannot exec in
                                     them, touch their files, or start one
  runanywhere secret <subcommand>    store secrets in the OS keychain for
                                     sessions to inject by name (see
                                     "runanywhere secret help")
  runanywhere selftest               boot a sandbox and verify exec + the
                                     egress policy end to end
  runanywhere version

Approval is deliberate: there is no flag that skips it. Interactive
starts prompt on a real terminal; agents use sandbox preflight → a human
approves in their conversation → sandbox start --approved=<digest>.
Changing what an existing sandbox may reach goes the same way, and is never
waived: sandbox update <name> --dry-run → a human approves → the printed
sandbox update --approved=<digest>, which restarts the box under the policy
they just read.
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
	case linuxns.InitArg:
		// Not a subcommand: this is the Linux backend re-execing this
		// binary as a sandbox's init, inside namespaces the parent already
		// created for it. It talks to its parent over an inherited
		// descriptor and never returns until the sandbox is over.
		err = linuxns.RunInit()
	case "sandbox":
		err = cmdSandbox(ctx, os.Args[2:])
	case "sandbox-daemon":
		err = cmdSandboxDaemon(ctx, os.Args[2:])
	case "mcp":
		err = cmdMCP(ctx, os.Args[2:])
	case "ui":
		err = cmdUI(ctx, os.Args[2:])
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
		Network: sandbox.NetworkPolicy{
			AllowHosts: []string{"example.com"},
			// A host the session itself was never granted, so the two
			// phases have different reach and the check below is about the
			// phase rather than about the allowlist.
			ProvisionHosts: []string{"www.google.com"},
		},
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

	// Phase 2: network policy. The provision phase reaches the provisioning
	// hosts as well as the session's own; the run phase must reach only the
	// session allowlist (example.com here).
	curl := func(url string, phase sandbox.Phase) (int, error) {
		return inst.Exec(ctx, sandbox.Command{
			Shell:  fmt.Sprintf("curl -sS -m 10 -o /dev/null %s", url),
			Phase:  phase,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		})
	}
	if code, err := curl("https://www.google.com", sandbox.PhaseProvision); err != nil || code != 0 {
		return fmt.Errorf("provision-phase egress to a provisioning host should work (status %d, err %v)", code, err)
	}
	fmt.Println("Provision phase: provisioning host reachable.")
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

	if err := selftestDetachedProcess(ctx, inst); err != nil {
		return err
	}

	if err := selftestRegistryScope(ctx, backend); err != nil {
		return err
	}

	if err := selftestPersistence(ctx, backend); err != nil {
		return err
	}

	fmt.Println("Selftest passed: sandbox booted, repo mounted, exec + network policy + detached processes + persistence verified.")
	return nil
}

// selftestDetachedProcess is the acceptance test for the exec that never
// returned: a command that leaves something running behind it, holding the
// SSH channel's stdout and stderr, must still finish when its FOREGROUND
// command does. Before this was fixed the exec below returned only when the
// background process exited — 60 seconds here, forever for a dev server — and
// the session's exec queue was wedged behind it the whole time.
//
// It also checks the other half: the detached process survives (that is the
// point of backgrounding it), and a cancelled exec leaves no tree behind.
func selftestDetachedProcess(ctx context.Context, inst sandbox.Instance) error {
	run := func(ctx context.Context, shell string, out io.Writer) (int, error) {
		return inst.Exec(ctx, sandbox.Command{
			Shell: shell, Phase: sandbox.PhaseRun,
			Stdout: out, Stderr: out,
		})
	}

	// No redirection: the backgrounded sleep inherits the channel's pipes,
	// so the guest never sends EOF until it exits.
	var out strings.Builder
	started := time.Now()
	execCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	code, err := run(execCtx, "sleep 60 & echo foreground-done", &out)
	cancel()
	elapsed := time.Since(started)
	switch {
	case err != nil || code != 0:
		return fmt.Errorf("an exec that backgrounds a process should still succeed (status %d, err %v)", code, err)
	case !strings.Contains(out.String(), "foreground-done"):
		return fmt.Errorf("output of a backgrounding exec was lost: %q", out.String())
	case elapsed > 20*time.Second:
		return fmt.Errorf("exec took %s: it waited on the detached process instead of the command", elapsed)
	}
	fmt.Printf("Detached process: exec returned in %s while its background process kept the channel open.\n", elapsed.Round(time.Millisecond))

	// The bracket keeps pgrep from matching the wrapper shell running this
	// very check: the pattern `sleep [6]0` is not itself "sleep 60".
	if code, err := run(ctx, "pgrep -f 'sleep [6]0' >/dev/null", nil); err != nil || code != 0 {
		return fmt.Errorf("the detached process should still be running (status %d, err %v)", code, err)
	}
	fmt.Println("Detached process: it kept running after the exec returned.")

	// A cancelled exec must take its whole tree with it, not leave an
	// orphaned wrapper shell and children reparented to init.
	killCtx, killCancel := context.WithTimeout(ctx, 3*time.Second)
	run(killCtx, "sh -c 'sleep 300'", nil)
	killCancel()
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, err := run(ctx, "pgrep -f 'sleep [3]00' >/dev/null", nil)
		if err == nil && code != 0 {
			fmt.Println("Cancelled exec: its process tree was reaped.")
			return nil
		}
		if time.Now().After(deadline) {
			run(ctx, "ps -eo pid,ppid,sid,stat,args | grep -v grep | grep '[s]leep 300'", os.Stdout)
			return fmt.Errorf("a cancelled exec left its process tree running in the guest")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// selftestPauseWithForward proves a paused box survives being poked through
// its forwarded port, and serves again on the same address afterwards.
//
// A bare pause/resume proves very little: with nothing touching the guest,
// the connection the instance holds simply idles through it. The forwarded
// port is the interesting part, because it is the one piece of a paused
// sandbox still reachable from outside — a browser tab left open on it is
// enough. Tunnelling such a connection writes into a guest whose vCPUs are
// stopped, nothing acknowledges it, and the host TCP stack eventually
// abandons the connection that every exec, probe and forward depends on.
// The listener stays open throughout, so the result looks like a broken
// server rather than a broken tunnel.
func selftestPauseWithForward(ctx context.Context, inst sandbox.Instance, exec func(sandbox.Instance, string) (int, error)) error {
	const guestPort = 8111
	// python3 is in the cloud image (cloud-init itself needs it), so this
	// needs no toolchain. Redirection plus setsid keeps the server from
	// holding the exec's channel open.
	start := fmt.Sprintf("setsid sh -c 'exec python3 -m http.server %d' >/dev/null 2>&1 </dev/null &", guestPort)
	if code, err := exec(inst, start); err != nil || code != 0 {
		return fmt.Errorf("starting a server in the guest (status %d, err %v)", code, err)
	}
	ready := false
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		if code, err := exec(inst, fmt.Sprintf("python3 -c 'import socket,sys; s=socket.socket(); sys.exit(s.connect_ex((\"127.0.0.1\",%d)))'", guestPort)); err == nil && code == 0 {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		return fmt.Errorf("the guest server never bound port %d", guestPort)
	}

	addr, err := inst.ForwardPort(ctx, guestPort)
	if err != nil {
		return fmt.Errorf("forwarding guest port %d: %w", guestPort, err)
	}
	if err := selftestProbeForward(addr, true); err != nil {
		return fmt.Errorf("the forwarded port should serve before the pause: %w", err)
	}

	if err := inst.Pause(ctx); err != nil {
		return fmt.Errorf("pausing the environment: %w", err)
	}
	// The poke that used to be fatal. It has to be refused, and refused
	// promptly: a connection that hangs here is one being tunnelled into
	// the frozen guest, which is the damage itself.
	started := time.Now()
	if err := selftestProbeForward(addr, false); err != nil {
		return err
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		return fmt.Errorf("a connection to a paused forward took %s to be refused: it was tunnelled into the frozen guest", elapsed.Round(time.Millisecond))
	}
	fmt.Println("Pause: a connection to the forwarded port was refused without reaching the frozen guest.")

	if err := inst.Resume(ctx); err != nil {
		return fmt.Errorf("resuming the environment: %w", err)
	}
	if code, err := exec(inst, "true"); err != nil || code != 0 {
		return fmt.Errorf("exec after pause/resume should work (status %d, err %v)", code, err)
	}
	if err := selftestProbeForward(addr, true); err != nil {
		return fmt.Errorf("the forwarded port should serve again after resume: %w", err)
	}
	fmt.Println("Persistence: pause + resume kept the guest and its forwarded port usable.")
	return nil
}

// selftestProbeForward connects to a forwarded address and reports whether
// something answered, checked against what the caller expected.
func selftestProbeForward(addr string, wantServed bool) error {
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		if wantServed {
			return fmt.Errorf("dialling %s: %w", addr, err)
		}
		return nil // refused at connect is a fine way to say no
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n"); err != nil && wantServed {
		return fmt.Errorf("writing to %s: %w", addr, err)
	}
	body, _ := io.ReadAll(conn)
	served := bytes.Contains(body, []byte("HTTP/"))
	switch {
	case wantServed && !served:
		return fmt.Errorf("forward at %s returned %q, want an HTTP response", addr, body)
	case !wantServed && served:
		return fmt.Errorf("a paused forward served a response — the connection reached the frozen guest")
	}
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
	// back usable, not need a reboot. It is done through a forwarded port
	// because that is what makes the check more than a formality — see
	// selftestPauseWithForward.
	if err := selftestPauseWithForward(ctx, inst, exec); err != nil {
		inst.Close(context.WithoutCancel(ctx))
		return err
	}

	if code, err := exec(inst, "echo durable > $HOME/marker.txt && sync"); err != nil || code != 0 {
		inst.Close(context.WithoutCancel(ctx))
		return fmt.Errorf("writing the marker to the guest disk failed (status %d, err %v)", code, err)
	}
	if err := inst.Close(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("stopping the environment: %w", err)
	}
	// What the durable state is called is the backend's business — a disk
	// image on macOS, a directory layer on Linux. What the seam promises is
	// that Close leaves it behind.
	if entries, err := os.ReadDir(stateDir); err != nil || len(entries) == 0 {
		return fmt.Errorf("a persistent instance must keep its state after Close (state dir %s is empty, err %v)", stateDir, err)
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
