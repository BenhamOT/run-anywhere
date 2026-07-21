package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"runanywhere/internal/sandbox"
)

// The wire protocol: a client sends one request JSON object, the daemon
// answers with a stream of frames on the same connection. Exec output
// travels as base64 Data frames (output is arbitrary bytes; JSON strings
// must be UTF-8) and always ends with a Done frame.
type request struct {
	Op    string `json:"op"` // "ping", "exec", "stop"
	Shell string `json:"shell,omitempty"`
}

type frame struct {
	OK    bool   `json:"ok,omitempty"`
	State *State `json:"state,omitempty"`

	Stream string `json:"stream,omitempty"` // "stdout" or "stderr"
	Data   []byte `json:"data,omitempty"`

	Done  bool   `json:"done,omitempty"`
	Exit  int    `json:"exit,omitempty"`
	Error string `json:"error,omitempty"`
}

// SecretEnvPrefix marks environment variables the launcher uses to hand
// secret values to the daemon process: env is inherited, not written to
// disk or argv. The daemon consumes and unsets them immediately.
const SecretEnvPrefix = "RUNANYWHERE_SECRET_"

// RunDaemon is the body of the hidden `sandbox-daemon` command: boot the
// VM for the session claimed at root/name, then serve the socket until
// stopped, idle-timed-out, or ctx is canceled. The launcher has already
// written state.json with the approved spec and pointed our
// stdout/stderr at session.log, so plain prints are the session log.
func RunDaemon(ctx context.Context, root, name string, backend sandbox.Backend) error {
	st, err := LoadState(root, name)
	if err != nil {
		return err
	}
	spec := st.Spec

	fail := func(err error) error {
		st.Status = StatusFailed
		st.Error = err.Error()
		SaveState(root, st)
		return err
	}

	st.PID = os.Getpid()
	st.Backend = backend.Name()
	if err := SaveState(root, st); err != nil {
		return err
	}

	// Secrets arrive via our own environment; consume and drop them
	// before anything else runs so they exist only in this map.
	secretValues := map[string]string{}
	for _, sname := range spec.SecretNames {
		key := SecretEnvPrefix + sname
		if v := os.Getenv(key); v != "" {
			secretValues[sname] = v
		}
		os.Unsetenv(key)
	}

	if err := backend.Available(ctx); err != nil {
		return fail(err)
	}
	fmt.Printf("[session %s] booting sandbox (%s)…\n", name, backend.Name())
	inst, err := backend.Create(ctx, spec.sandboxSpec(secretValues))
	if err != nil {
		return fail(fmt.Errorf("creating sandbox: %w", err))
	}
	defer inst.Close(context.WithoutCancel(ctx))

	st.Forwards = map[string]string{}
	for _, port := range spec.ForwardPorts {
		addr, err := inst.ForwardPort(ctx, port)
		if err != nil {
			return fail(fmt.Errorf("forwarding port %d: %w", port, err))
		}
		st.Forwards[strconv.Itoa(port)] = addr
		fmt.Printf("[session %s] guest port %d → %s\n", name, port, addr)
	}

	sock := SocketPath(root, name)
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return fail(err)
	}
	defer ln.Close()

	st.Status = StatusReady
	if err := SaveState(root, st); err != nil {
		return fail(err)
	}
	fmt.Printf("[session %s] ready\n", name)

	d := &daemon{
		ctx:      ctx,
		root:     root,
		inst:     inst,
		state:    st,
		activity: make(chan struct{}, 1),
		stop:     make(chan struct{}),
	}
	go d.acceptLoop(ln)

	// Lifecycle: a stop request, the idle timer, or signal/ctx — first
	// one wins. The deferred Close tears the VM down on every path.
	idle := spec.Idle()
	var idleCh <-chan time.Time
	timer := time.NewTimer(24 * time.Hour)
	defer timer.Stop()
	if idle > 0 {
		timer.Reset(idle)
		idleCh = timer.C
	}
	for {
		select {
		case <-d.activity:
			if idle > 0 {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idle)
			}
		case <-idleCh:
			fmt.Printf("[session %s] idle for %s, stopping\n", name, idle)
			d.shutdown(ln)
			return nil
		case <-d.stop:
			fmt.Printf("[session %s] stop requested\n", name)
			d.shutdown(ln)
			return nil
		case <-ctx.Done():
			fmt.Printf("[session %s] terminating\n", name)
			d.shutdown(ln)
			return nil
		}
	}
}

type daemon struct {
	ctx      context.Context
	root     string
	inst     sandbox.Instance
	state    *State
	execMu   sync.Mutex // one exec at a time; keeps output and firewall transitions ordered
	activity chan struct{}
	stopOnce sync.Once
	stop     chan struct{}
}

// shutdown closes the listener and removes the whole session dir: the VM
// teardown happens via the deferred inst.Close in RunDaemon. A cleanly
// stopped session leaves nothing behind.
func (d *daemon) shutdown(ln net.Listener) {
	ln.Close()
	d.inst.Close(context.WithoutCancel(d.ctx))
	Remove(d.root, d.state.Spec.Name)
}

func (d *daemon) touch() {
	select {
	case d.activity <- struct{}{}:
	default:
	}
}

func (d *daemon) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return // listener closed: shutting down
		}
		d.touch()
		go d.handle(conn)
	}
}

func (d *daemon) handle(conn net.Conn) {
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var req request
	if err := dec.Decode(&req); err != nil {
		return
	}
	enc := &lockedEncoder{enc: json.NewEncoder(conn)}

	switch req.Op {
	case "ping":
		enc.Encode(frame{OK: true, State: d.state, Done: true})
	case "stop":
		enc.Encode(frame{OK: true, Done: true})
		d.stopOnce.Do(func() { close(d.stop) })
	case "exec":
		d.execOne(conn, enc, req.Shell)
	default:
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

// execOne runs one command under the session policy, streaming output
// frames to the client and echoing them to the session log (our stdout).
func (d *daemon) execOne(conn net.Conn, enc *lockedEncoder, shell string) {
	if strings.TrimSpace(shell) == "" {
		enc.Encode(frame{Done: true, Exit: -1, Error: "empty command"})
		return
	}

	// If the client disconnects mid-exec (agent timeout, Ctrl-C), kill
	// the command instead of wedging the session behind execMu forever.
	execCtx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	go func() {
		io.Copy(io.Discard, conn) // returns when the peer closes
		cancel()
	}()

	d.execMu.Lock()
	defer d.execMu.Unlock()
	defer d.touch() // long execs shouldn't count as idle time

	fmt.Printf("\n$ %s\n", shell)
	code, err := d.inst.Exec(execCtx, sandbox.Command{
		Shell: shell,
		// The session policy, fixed at approval time. Never widened
		// per exec.
		AllowRegistries: d.state.Spec.AllowRegistries,
		Stdout:          io.MultiWriter(os.Stdout, &frameWriter{enc: enc, stream: "stdout"}),
		Stderr:          io.MultiWriter(os.Stderr, &frameWriter{enc: enc, stream: "stderr"}),
	})
	f := frame{Done: true, Exit: code}
	if err != nil && !errors.Is(err, context.Canceled) {
		f.Error = err.Error()
	}
	fmt.Printf("(exit %d)\n", code)
	enc.Encode(f)
}

// lockedEncoder serializes concurrent frame writes (stdout and stderr
// stream from separate goroutines inside the SSH session).
type lockedEncoder struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (l *lockedEncoder) Encode(f frame) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enc.Encode(f)
}

type frameWriter struct {
	enc    *lockedEncoder
	stream string
}

func (w *frameWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	data := make([]byte, len(p))
	copy(data, p)
	if err := w.enc.Encode(frame{Stream: w.stream, Data: data}); err != nil {
		return 0, err
	}
	return len(p), nil
}
