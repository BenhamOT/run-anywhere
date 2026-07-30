package vz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"runanywhere/internal/sandbox"
)

// generateSSHKey makes an ed25519 keypair for one VM: the signer stays in
// memory on the host, the authorized_keys line goes into the cloud-init
// seed. For an ephemeral VM nothing is persisted (unless debug mode writes
// the returned private key out), so a stopped VM is unreachable — see
// savePrivateKey for the one case that has to keep it.
func generateSSHKey() (ssh.Signer, string, ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, "", nil, err
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		return nil, "", nil, err
	}
	authorized := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	return signer, authorized, priv, nil
}

// savePrivateKey writes a persistent instance's key to disk, 0600.
//
// A durable environment's authorized_keys is baked into its guest disk by
// cloud-init on the boot that created it, and cloud-init will not revisit
// it (same instance-id, no per-instance re-run) — so the only way to reach
// the box again after a stop is to keep the matching private key. It lives
// beside the disk it unlocks, under the user's own cache dir: anyone who
// can read this file can already read the guest filesystem next to it.
// Session secret *values* are unaffected and still never touch disk.
func savePrivateKey(path string, key ed25519.PrivateKey) error {
	block, err := ssh.MarshalPrivateKey(key, "runanywhere")
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}

// loadSigner reads back a key written by savePrivateKey.
func loadSigner(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

// dialSSHOnce makes a single attempt to reach sshd inside the guest. The
// caller retries: first boot includes cloud-init user creation, so early
// refusals and auth failures are expected, and on a re-attach the address
// itself may still be settling (see vmHandle.dialGuest).
func dialSSHOnce(addr string, signer ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: guestUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// The VM is on a host-local NAT subnet and only our key can log
		// in; there is no host key to pin yet.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

// guestExecDir is where an exec's payload records the pid of the session it
// leads. It is per-exec state with no value across a reboot, which is why it
// lives in /tmp rather than the guest's home or the /app mount.
const guestExecDir = "/tmp/runanywhere-exec"

// guestScript is one exec's remote payload: the shell text sshd runs, and
// the guest path where that payload records its session leader's pid. The
// pid file is the handle killExecSession uses to reap the whole tree when an
// exec is cancelled.
type guestScript struct {
	Text    string
	PIDFile string
}

// buildScript wraps a command for execution in the guest: run
// from the app dir with the sandbox env exported. ~/.local/bin is on PATH
// because toolchain bootstrappers (uv) install there.
//
// The caller's command line runs under `setsid -w`, in a session of its own:
//
//   - sshd signals only the process it forked, so a cancelled exec used to
//     kill nothing below the wrapper shell — three cancelled `uv run` execs
//     left three orphaned bash → uv → server trees behind, which for a
//     `--persist` environment accumulates for as long as the box lives. With
//     one session per exec, cancellation has a whole tree to aim at, and the
//     payload records the pid to aim it with (that pid is also the session
//     id, since a setsid child leads its own session).
//   - `-w` keeps the exit status meaningful: setsid waits for the payload and
//     exits with its status, so sshd still reports one exit-status for the
//     command the caller asked for.
//
// A guest without setsid falls back to running the payload in this shell —
// the command still works, only the reaping is lost.
func buildScript(spec sandbox.Spec, cmd sandbox.Command, guestAppDir string) guestScript {
	pidFile := guestExecDir + "/" + newExecID() + ".pid"
	var b strings.Builder
	b.WriteString(`export PATH="$HOME/.local/bin:$PATH"` + "\n")
	fmt.Fprintf(&b, "cd %s || exit 97\n", shellQuote(guestAppDir))
	// Expandable env first (double-quoted: $VAR expands, secrets never
	// travel here), then literal env (single-quoted) which can shadow.
	for _, kv := range mergedEnv(spec.ExpandEnv, nil) {
		fmt.Fprintf(&b, "export %s\n", shellQuoteExpand(kv))
	}
	for _, kv := range mergedEnv(spec.Env, cmd.ExtraEnv) {
		fmt.Fprintf(&b, "export %s\n", shellQuote(kv))
	}

	// The payload: announce the session leader, drop the note on the way
	// out, then the caller's command line. Both bookkeeping lines are
	// silenced — an unwritable /tmp must cost the reaping, never a line of
	// output in the caller's stream.
	var payload strings.Builder
	fmt.Fprintf(&payload, "echo $$ > %s 2>/dev/null\n", shellQuote(pidFile))
	fmt.Fprintf(&payload, "trap 'rm -f %s 2>/dev/null' EXIT\n", shellQuote(pidFile))
	payload.WriteString(cmd.Shell)
	payload.WriteString("\n")

	fmt.Fprintf(&b, "mkdir -p %s 2>/dev/null\n", shellQuote(guestExecDir))
	fmt.Fprintf(&b, "__ra_payload=%s\n", shellQuote(payload.String()))
	b.WriteString("if command -v setsid >/dev/null 2>&1; then\n")
	b.WriteString("  exec setsid -w bash -c \"$__ra_payload\"\n")
	b.WriteString("fi\n")
	b.WriteString("eval \"$__ra_payload\"\n")
	return guestScript{Text: b.String(), PIDFile: pidFile}
}

// newExecID names one exec's pid file. It only has to be unique among the
// execs alive in a guest at the same time.
func newExecID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func mergedEnv(base, extra map[string]string) []string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	kvs := make([]string, 0, len(merged))
	for k, v := range merged {
		kvs = append(kvs, k+"="+v)
	}
	return kvs
}

// shellQuote single-quotes s for POSIX sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteExpand double-quotes s, escaping everything except $ so
// variable references like $HOME still expand in the guest.
func shellQuoteExpand(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return `"` + s + `"`
}

// outputDrainGrace is how long runGuest keeps copying stdout/stderr after
// the guest has reported the command's exit status, restarted on every write.
// It bounds how long a process that inherited the channel's pipes may delay a
// command that has already finished — not how much output a command may
// produce, since output still arriving keeps the drain open.
const outputDrainGrace = 500 * time.Millisecond

// killGraceTimeout bounds the best-effort reap of a cancelled exec's process
// tree. The exec is already being abandoned; a guest that cannot answer
// promptly must not hold the caller up as well.
const killGraceTimeout = 5 * time.Second

// runScript executes a RunAnywhere-authored command (toolchain setup, a
// firewall apply, a liveness probe) and returns its exit code. These are
// fixed command lines that terminate on their own, so they need no pid file
// and nothing to reap.
func runScript(ctx context.Context, client *ssh.Client, script string, stdout, stderr io.Writer) (int, error) {
	return runGuest(ctx, client, guestScript{Text: script}, stdout, stderr)
}

// runGuest executes script in a fresh SSH session and returns its exit code,
// mirroring sandbox.Instance.Exec semantics.
//
// It deliberately does not use ssh.Session.Wait. Wait returns only once the
// stdout/stderr copies have finished too, and those end at channel EOF —
// which the guest sends only when the LAST holder of the channel's pipes lets
// go. Any process the command leaves running with those pipes inherited (a
// dev server, anything under `uv run`, which keeps its wrapper shell blocked
// in wait()) therefore got to decide when the foreground command had
// "finished", and an exec that never returns holds the session's exec queue
// for as long as that process lives. Here the remote exit status ends the
// command; whatever output is still in flight gets a bounded drain after it
// and is then abandoned.
func runGuest(ctx context.Context, client *ssh.Client, script guestScript, stdout, stderr io.Writer) (int, error) {
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		return -1, err
	}
	defer ch.Close()

	// Once this function returns the caller owns its writers again: the
	// session daemon has already framed a done frame onto them, and a
	// detached process still holding the channel must not write after it.
	out := &drainWriter{w: stdout, active: make(chan struct{}, 1)}
	errOut := &drainWriter{w: stderr, active: out.active}
	defer func() { out.detach(); errOut.detach() }()

	status := make(chan execResult, 1)
	go readExitStatus(reqs, status)

	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(&execRequest{Command: script.Text})); err != nil {
		return -1, err
	} else if !ok {
		return -1, fmt.Errorf("guest refused to run the command")
	}
	// No stdin: signal EOF immediately rather than leaving the command's
	// stdin open on a channel nobody writes to.
	ch.CloseWrite()

	copies := make(chan struct{}, 2)
	go func() { io.Copy(out, ch); copies <- struct{}{} }()
	go func() { io.Copy(errOut, ch.Stderr()); copies <- struct{}{} }()

	select {
	case <-ctx.Done():
		// Kill what we can reach: the process sshd forked, then — for a
		// caller's command, which runs in a session of its own — everything
		// that session still holds.
		ch.SendRequest("signal", false, ssh.Marshal(&signalRequest{Signal: string(ssh.SIGKILL)}))
		ch.Close()
		killExecSession(client, script.PIDFile)
		return -1, ctx.Err()
	case res := <-status:
		drainOutput(copies, out.active)
		if res.err != nil {
			return -1, res.err
		}
		return res.code, nil
	}
}

// drainOutput waits for the output copies to finish after the exit status has
// arrived, giving up once nothing new has arrived for outputDrainGrace. The
// normal case costs nothing: a command whose children all exited leaves the
// channel at EOF, so both copies are already done.
func drainOutput(copies <-chan struct{}, active <-chan struct{}) {
	timer := time.NewTimer(outputDrainGrace)
	defer timer.Stop()
	for remaining := 2; remaining > 0; {
		select {
		case <-copies:
			remaining--
		case <-active:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(outputDrainGrace)
		case <-timer.C:
			return // something still holds the pipes; it is not our command
		}
	}
}

// killExecSession reaps a cancelled exec's process tree. The payload recorded
// the pid of the session it leads, so one kill covers the whole tree —
// including grandchildren that reparented to init, which is what a signal to
// sshd's own child never reached.
func killExecSession(client *ssh.Client, pidFile string) {
	if pidFile == "" {
		return
	}
	quoted := shellQuote(pidFile)
	// The sid check is what makes a reused pid harmless: the recorded pid
	// led its own session, so anything that is not still a session leader
	// under that number is not the tree we started.
	script := fmt.Sprintf(`pid=$(cat %s 2>/dev/null) || exit 0
[ -n "$pid" ] || exit 0
rm -f %s 2>/dev/null
[ "$(ps -o sid= -p "$pid" 2>/dev/null | tr -d ' ')" = "$pid" ] || exit 0
kill -KILL -"$pid" 2>/dev/null
pkill -KILL -s "$pid" 2>/dev/null
exit 0`, quoted, quoted)
	ctx, cancel := context.WithTimeout(context.Background(), killGraceTimeout)
	defer cancel()
	runScript(ctx, client, script, nil, nil)
}

// execRequest and signalRequest are the wire payloads of the two channel
// requests we send (RFC 4254 §6.5, §6.9).
type execRequest struct{ Command string }

type signalRequest struct{ Signal string }

// exitSignalMsg is the guest's report that the command died from a signal
// (RFC 4254 §6.10).
type exitSignalMsg struct {
	Signal     string
	CoreDumped bool
	Error      string
	Lang       string
}

type execResult struct {
	code int
	err  error
}

// readExitStatus turns the channel's request stream into one result. The
// result is delivered the moment the guest reports it, which is the whole
// point: nothing about the command's output can delay or withhold it.
func readExitStatus(reqs <-chan *ssh.Request, out chan<- execResult) {
	send := func(res execResult) {
		select {
		case out <- res:
		default: // first answer wins
		}
	}
	for req := range reqs {
		switch req.Type {
		case "exit-status":
			if len(req.Payload) >= 4 {
				send(execResult{code: int(binary.BigEndian.Uint32(req.Payload))})
			}
		case "exit-signal":
			var msg exitSignalMsg
			if err := ssh.Unmarshal(req.Payload, &msg); err == nil {
				// Same convention a shell reports a signalled child with,
				// and what ssh.ExitError used to give us here.
				send(execResult{code: 128 + signalNumber(msg.Signal)})
			}
		}
		if req.WantReply {
			req.Reply(false, nil)
		}
	}
	// The channel closed without the guest ever saying how the command
	// ended: the connection or the guest went away mid-command, which is an
	// error rather than a silent success.
	send(execResult{code: -1, err: fmt.Errorf("guest closed the command channel without reporting an exit status")})
}

// signalNumber maps the RFC 4254 signal names to Linux numbers, for the
// 128+n exit convention.
var signalNumbers = map[string]int{
	"HUP": 1, "INT": 2, "QUIT": 3, "ILL": 4, "ABRT": 6, "FPE": 8,
	"KILL": 9, "USR1": 10, "SEGV": 11, "USR2": 12, "PIPE": 13,
	"ALRM": 14, "TERM": 15,
}

func signalNumber(name string) int { return signalNumbers[name] }

// drainWriter is one exec's output stream: it reports write activity, so the
// post-exit drain can tell "still arriving" from "nothing left", and it can
// be detached, after which writes are discarded rather than reaching a
// caller that has already been told the command finished.
type drainWriter struct {
	mu       sync.Mutex
	w        io.Writer
	detached bool
	active   chan struct{}
}

func (d *drainWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case d.active <- struct{}{}:
	default:
	}
	if d.detached || d.w == nil {
		return len(p), nil
	}
	return d.w.Write(p)
}

func (d *drainWriter) detach() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.detached = true
}

// forwarder proxies a host listener to a guest port through the SSH
// connection (direct-tcpip), the same mechanism as `ssh -L`.
//
// It asks for the SSH connection per accepted connection instead of holding
// one, because that connection does not live as long as the forward does: a
// pause can leave it dead, and Resume replaces it wholesale. A forwarder
// that captured the client would keep dialling a corpse for the life of the
// box, and the host listener staying open the whole time is what makes that
// look like a broken server rather than a broken tunnel.
type forwarder struct {
	ln   net.Listener
	dial func() (*ssh.Client, error)
}

// startForward listens on 127.0.0.1 (preferring the same port number as
// the guest, falling back to an ephemeral one) and tunnels each accepted
// connection to 127.0.0.1:guestPort inside the guest.
//
// dial supplies the connection to tunnel through, and may refuse — while the
// guest is paused there is nothing safe to tunnel into, and a refusal here is
// what keeps a connection from being written into a frozen guest. The
// listener stays open either way, so the host address a caller was given
// survives a pause instead of being surrendered to whatever grabs the port
// next.
func startForward(dial func() (*ssh.Client, error), guestPort int) (*forwarder, string, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
	if err != nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, "", err
		}
	}
	f := &forwarder{ln: ln, dial: dial}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go func() {
				defer conn.Close()
				client, err := f.dial()
				if err != nil {
					return // paused, or no usable connection: refuse, don't tunnel
				}
				remote, err := client.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
				if err != nil {
					return
				}
				defer remote.Close()
				go io.Copy(remote, conn)
				io.Copy(conn, remote)
			}()
		}
	}()
	return f, ln.Addr().String(), nil
}

func (f *forwarder) Close() error { return f.ln.Close() }
