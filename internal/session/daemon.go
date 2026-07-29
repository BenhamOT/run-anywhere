package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"runanywhere/internal/sandbox"
	"runanywhere/internal/toolchain"
)

// The wire protocol: a client sends one request JSON object, the daemon
// answers with a stream of frames on the same connection. Exec output
// travels as base64 Data frames (output is arbitrary bytes; JSON strings
// must be UTF-8) and always ends with a Done frame. File ops are scoped
// strictly to the workspace mount (the dir at /app) and answer with a
// single Done frame carrying Data or Files.
type request struct {
	Op    string `json:"op"` // "ping", "exec", "install", "pause", "resume", "stop", "write_file", "read_file", "list_files"
	Shell string `json:"shell,omitempty"`
	// Packages is the package list for the install op.
	Packages []string `json:"packages,omitempty"`
	// Path is workspace-relative, for the file ops.
	Path string `json:"path,omitempty"`
	// Data is the content for write_file (base64 over the wire).
	Data []byte `json:"data,omitempty"`
}

type frame struct {
	OK    bool   `json:"ok,omitempty"`
	State *State `json:"state,omitempty"`

	Stream string `json:"stream,omitempty"` // "stdout" or "stderr"
	Data   []byte `json:"data,omitempty"`

	// Files is a list_files reply.
	Files []FileEntry `json:"files,omitempty"`

	Done  bool   `json:"done,omitempty"`
	Exit  int    `json:"exit,omitempty"`
	Error string `json:"error,omitempty"`
}

// FileEntry is one row of a list_files reply.
type FileEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir,omitempty"`
}

// maxFileTransfer bounds a single JSON-framed file transfer. Bigger
// payloads should move through the repo mount or be split by an exec.
const maxFileTransfer = 8 << 20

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

	// Claim the session's liveness lock first and hold it for the life of
	// this process: it is what every other command reads to decide whether
	// this daemon exists, and the kernel releases it however we die.
	lock, err := holdLock(root, name)
	if err != nil {
		return err
	}
	defer lock.Close()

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
	// before anything else runs so they exist only in this map. Iterate the
	// effective set so a capability's credential is picked up too.
	secretValues := map[string]string{}
	for _, sname := range spec.EffectiveSecretNames() {
		key := SecretEnvPrefix + sname
		if v := os.Getenv(key); v != "" {
			secretValues[sname] = v
		}
		os.Unsetenv(key)
	}

	// The runtime was validated before the daemon spawned; re-resolve it
	// here for the provisioning steps and env.
	rt, err := toolchain.Lookup(spec.Runtime)
	if err != nil {
		return fail(err)
	}

	// The workspace mount: the declared repo dir, or a scratch dir that
	// lives (and dies) with the session when the spec has none.
	appDir := spec.RepoDir
	if appDir == "" {
		appDir = WorkspaceDir(root, name)
		if err := os.MkdirAll(appDir, 0o755); err != nil {
			return fail(fmt.Errorf("creating session workspace: %w", err))
		}
		st.Workspace = appDir
	}

	if err := backend.Available(ctx); err != nil {
		return fail(err)
	}
	// A persistent environment's guest disk lives in the session dir and
	// outlives this process; an ephemeral session gets no state dir, so
	// the backend discards everything on Close as before.
	stateDir := ""
	if spec.Persist {
		stateDir = VMDir(root, name)
	}
	fmt.Printf("[session %s] booting sandbox (%s)…\n", name, backend.Name())
	inst, err := backend.Create(ctx, spec.sandboxSpec(secretValues, appDir, stateDir))
	if err != nil {
		return fail(fmt.Errorf("creating sandbox: %w", err))
	}
	defer inst.Close(context.WithoutCancel(ctx))

	// Provision the runtime and the approved packages before any user
	// command. These are fixed, RunAnywhere-authored commands and run
	// under install-phase egress — the session's own policy (including a
	// zero-grant deny-all) applies to everything after.
	//
	// A resumed environment already carries both on its disk, so it skips
	// straight past: that is what makes resume cheap, and it keeps a
	// long-lived box from re-entering provision-phase egress on every
	// boot.
	if st.Provisioned.Matches(rt.Name, spec.Packages) {
		fmt.Printf("[session %s] runtime %s and approved packages already on this disk\n", name, rt.Name)
	} else {
		for _, step := range rt.Setup {
			fmt.Printf("[session %s] provisioning runtime %s: $ %s\n", name, rt.Name, step)
			code, err := inst.Exec(ctx, sandbox.Command{
				Shell:  step,
				Phase:  sandbox.PhaseProvision,
				Stdout: os.Stdout,
				Stderr: os.Stderr,
			})
			if err != nil {
				return fail(fmt.Errorf("provisioning runtime %s: %w", rt.Name, err))
			}
			if code != 0 {
				return fail(fmt.Errorf("provisioning runtime %s: %q exited with status %d", rt.Name, step, code))
			}
		}

		if len(spec.Packages) > 0 {
			installCmd, err := rt.InstallCommand(spec.Packages)
			if err != nil {
				return fail(err)
			}
			fmt.Printf("[session %s] installing packages: $ %s\n", name, installCmd)
			code, err := inst.Exec(ctx, sandbox.Command{
				Shell:  installCmd,
				Phase:  sandbox.PhaseProvision,
				Stdout: os.Stdout,
				Stderr: os.Stderr,
			})
			if err != nil {
				return fail(fmt.Errorf("installing packages: %w", err))
			}
			if code != 0 {
				return fail(fmt.Errorf("installing packages exited with status %d", code))
			}
		}
		// Only durable disks remember: an ephemeral session's disk never
		// lives long enough for the question to come up again.
		if spec.Persist {
			st.Provisioned = &Provisioned{Runtime: rt.Name, Packages: spec.Packages}
			if err := SaveState(root, st); err != nil {
				return fail(err)
			}
		}
	}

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
	st.Stopped = time.Time{}
	if err := SaveState(root, st); err != nil {
		return fail(err)
	}
	fmt.Printf("[session %s] ready\n", name)

	d := &daemon{
		ctx:      ctx,
		root:     root,
		inst:     inst,
		state:    st,
		appDir:   appDir,
		activity: make(chan struct{}, 1),
		stop:     make(chan struct{}),
	}
	go d.acceptLoop(ln)

	// Lifecycle: a stop request, the idle timer, the lifetime cap, or
	// signal/ctx — first one wins. The deferred Close tears the VM down
	// on every path.
	idle := spec.Idle()
	var idleCh <-chan time.Time
	timer := time.NewTimer(24 * time.Hour)
	defer timer.Stop()
	if idle > 0 {
		timer.Reset(idle)
		idleCh = timer.C
	}
	var ageCh <-chan time.Time
	if maxAge := spec.MaxAge(); maxAge > 0 {
		ageTimer := time.NewTimer(maxAge)
		defer ageTimer.Stop()
		ageCh = ageTimer.C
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
		case <-ageCh:
			fmt.Printf("[session %s] max lifetime %s reached, stopping\n", name, spec.MaxAge())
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
	appDir   string     // host dir mounted at /app: repo dir or workspace
	execMu   sync.Mutex // one exec at a time; keeps output and firewall transitions ordered
	stateMu  sync.Mutex // guards state, which pause/resume mutate while clients read it
	state    *State
	paused   bool
	activity chan struct{}
	stopOnce sync.Once
	stop     chan struct{}
}

// setStatus records a lifecycle change in state.json, which is what
// `sandbox list` and a client's Ping read.
func (d *daemon) setStatus(status string) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	d.state.Status = status
	if err := SaveState(d.root, d.state); err != nil {
		fmt.Printf("[session %s] recording status %s: %v\n", d.state.Spec.Name, status, err)
	}
}

// snapshot copies the state for a reply frame, so an encode never races a
// concurrent status change.
func (d *daemon) snapshot() *State {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	st := *d.state
	return &st
}

// shutdown closes the listener and tears the VM down (the deferred
// inst.Close in RunDaemon does it again; Close is idempotent). An
// ephemeral session then removes its whole state dir — a cleanly stopped
// session leaves nothing behind. A persistent environment keeps its dir:
// the guest disk, the workspace and the approved spec are the environment,
// and `sandbox resume` re-attaches to them.
func (d *daemon) shutdown(ln net.Listener) {
	ln.Close()
	d.inst.Close(context.WithoutCancel(d.ctx))
	name := d.state.Spec.Name
	if !d.state.Spec.Persist {
		Remove(d.root, name)
		return
	}
	os.Remove(SocketPath(d.root, name))
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	d.state.Status = StatusStopped
	d.state.PID = 0
	d.state.Forwards = nil
	d.state.Stopped = time.Now()
	if err := SaveState(d.root, d.state); err != nil {
		fmt.Printf("[session %s] recording stopped state: %v\n", name, err)
	}
	fmt.Printf("[session %s] parked — disk kept in %s\n", name, VMDir(d.root, name))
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
		enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
	case "stop":
		enc.Encode(frame{OK: true, Done: true})
		d.stopOnce.Do(func() { close(d.stop) })
	case "pause":
		d.pause(enc)
	case "resume":
		d.resume(enc)
	case "exec":
		d.execOne(conn, enc, req.Shell)
	case "install":
		d.installPackages(conn, enc, req.Packages)
	case "write_file":
		d.writeFile(enc, req.Path, req.Data)
	case "read_file":
		d.readFile(enc, req.Path)
	case "list_files":
		d.listFiles(enc, req.Path)
	default:
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

// pause suspends the guest. It takes execMu so a command already in
// flight finishes first: freezing the guest under a running exec would
// hang the client holding it with no way to tell why.
func (d *daemon) pause(enc *lockedEncoder) {
	d.execMu.Lock()
	defer d.execMu.Unlock()
	if !d.paused {
		if err := d.inst.Pause(d.ctx); err != nil {
			enc.Encode(frame{Done: true, Error: err.Error()})
			return
		}
		d.paused = true
		d.setStatus(StatusPaused)
		fmt.Printf("[session %s] paused\n", d.state.Spec.Name)
	}
	enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
}

// resume restarts a paused guest, and is a no-op on a running one — a
// client that has lost track of the state can always call it.
func (d *daemon) resume(enc *lockedEncoder) {
	d.execMu.Lock()
	defer d.execMu.Unlock()
	if d.paused {
		if err := d.inst.Resume(d.ctx); err != nil {
			enc.Encode(frame{Done: true, Error: err.Error()})
			return
		}
		d.paused = false
		d.setStatus(StatusReady)
		fmt.Printf("[session %s] resumed\n", d.state.Spec.Name)
	}
	d.touch()
	enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
}

// execOne runs one command under the session policy, streaming output
// frames to the client and echoing them to the session log (our stdout).
func (d *daemon) execOne(conn net.Conn, enc *lockedEncoder, shell string) {
	// Agent-authored code always runs in the run phase; which hosts that
	// resolves to was fixed at approval time and lives in the spec's
	// network policy, not here.
	d.stream(conn, enc, shell, sandbox.PhaseRun)
}

// installPackages runs the runtime's package manager for a mid-session
// install. Only sessions approved with registry egress may do this — the
// human already granted installs for the whole session; anything else
// would widen the policy after approval, which nothing is allowed to do.
func (d *daemon) installPackages(conn net.Conn, enc *lockedEncoder, pkgs []string) {
	spec := d.state.Spec
	if !spec.AllowRegistries {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q was approved without package-registry egress, and an install now would widen that policy — declare the packages when starting a session (--pkg / \"packages\", part of the approval digest) or start one with registries allowed", spec.Name)})
		return
	}
	rt, err := toolchain.Lookup(spec.Runtime)
	var shell string
	if err == nil {
		shell, err = rt.InstallCommand(pkgs)
	}
	if err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	// A mid-session install stays in the run phase: this session was
	// approved with registry egress, so the registry hosts are already in
	// its run-phase allowlist. Nothing here needs — or is able — to widen
	// the policy, which is what keeps the backend's lockdown one-way.
	d.stream(conn, enc, shell, sandbox.PhaseRun)
}

// stream executes one shell command and streams its output frames to the
// client, echoing them to the session log (our stdout).
func (d *daemon) stream(conn net.Conn, enc *lockedEncoder, shell string, phase sandbox.Phase) {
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

	// A paused guest runs nothing; say so instead of blocking on a VM
	// whose vCPUs are stopped.
	if d.paused {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q is paused — run `sandbox resume %s` first", d.state.Spec.Name, d.state.Spec.Name)})
		return
	}

	fmt.Printf("\n$ %s\n", shell)
	code, err := d.inst.Exec(execCtx, sandbox.Command{
		Shell:  shell,
		Phase:  phase,
		Stdout: io.MultiWriter(os.Stdout, &frameWriter{enc: enc, stream: "stdout"}),
		Stderr: io.MultiWriter(os.Stderr, &frameWriter{enc: enc, stream: "stderr"}),
	})
	f := frame{Done: true, Exit: code}
	if err != nil && !errors.Is(err, context.Canceled) {
		f.Error = err.Error()
	}
	fmt.Printf("(exit %d)\n", code)
	enc.Encode(f)
}

// The file ops do host-side IO on the workspace mount — the same bytes
// the guest sees at /app, without paying an exec round-trip or shell
// quoting. hostPath is the security boundary: everything below it must
// stay inside the mount.

func (d *daemon) writeFile(enc *lockedEncoder, rel string, data []byte) {
	if len(data) > maxFileTransfer {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("file exceeds the %d-byte transfer limit — write it in parts or via an exec", maxFileTransfer)})
		return
	}
	full, err := d.hostPath(rel)
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	enc.Encode(frame{OK: true, Done: true})
}

func (d *daemon) readFile(enc *lockedEncoder, rel string) {
	full, err := d.hostPath(rel)
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	if fi, err := os.Stat(full); err == nil && fi.Size() > maxFileTransfer {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("file is %d bytes, over the %d-byte transfer limit — read it in parts via an exec", fi.Size(), maxFileTransfer)})
		return
	}
	b, err := os.ReadFile(full)
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	enc.Encode(frame{OK: true, Data: b, Done: true})
}

func (d *daemon) listFiles(enc *lockedEncoder, rel string) {
	full, err := d.hostPath(rel)
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	files := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		fe := FileEntry{Name: e.Name(), Dir: e.IsDir()}
		if info, err := e.Info(); err == nil && !e.IsDir() {
			fe.Size = info.Size()
		}
		files = append(files, fe)
	}
	enc.Encode(frame{OK: true, Files: files, Done: true})
}

// hostPath maps a workspace-relative path onto the host filesystem,
// refusing anything that would land outside the workspace mount:
// absolute paths, "..", and symlinks — which guest code can freely plant
// in /app — whose resolved target lies elsewhere on the host.
func (d *daemon) hostPath(rel string) (string, error) {
	if rel == "" {
		rel = "."
	}
	rel = filepath.ToSlash(rel)
	if path.IsAbs(rel) {
		return "", fmt.Errorf("path must be relative to the workspace (/app), got %q", rel)
	}
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path %q escapes the workspace", rel)
	}
	return resolveUnder(d.appDir, clean)
}

// resolveUnder resolves rel (cleaned, slash-separated, relative) against
// root component by component, following symlinks as the host would, and
// errors if any resolved step leaves root. Components that don't exist
// yet are appended verbatim — a path that doesn't exist can't be a
// symlink, and writes create it under the verified prefix.
func resolveUnder(root, rel string) (string, error) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	p := base
	if rel == "." {
		return p, nil
	}
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		p = filepath.Join(p, part)
		res, err := filepath.EvalSymlinks(p)
		if errors.Is(err, os.ErrNotExist) {
			return filepath.Join(append([]string{p}, parts[i+1:]...)...), nil
		}
		if err != nil {
			return "", err
		}
		if res != base && !strings.HasPrefix(res, base+string(os.PathSeparator)) {
			return "", fmt.Errorf("path %q escapes the workspace via a symlink", rel)
		}
		p = res
	}
	return p, nil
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
