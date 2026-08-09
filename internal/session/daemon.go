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
	// Op is "ping", "exec", "install", "pause", "resume", "stop",
	// "write_file", "read_file", "list_files", "start_process",
	// "stop_process", "restart_process", "edit_process", "list_processes",
	// "process_logs".
	Op    string `json:"op"`
	Shell string `json:"shell,omitempty"`
	// Packages is the package list for the install op.
	Packages []string `json:"packages,omitempty"`
	// Path is workspace-relative, for the file ops.
	Path string `json:"path,omitempty"`
	// Data is the content for write_file (base64 over the wire).
	Data []byte `json:"data,omitempty"`
	// Process names the managed process a process op acts on; Shell
	// carries its command line on start_process.
	Process string `json:"process,omitempty"`
	// Autostart marks a managed process to be started again on every boot
	// of its environment. Tri-state on purpose: nil is "the caller did not
	// say", which on a restart-by-name means "keep what was recorded"
	// rather than "off" — see startProcess.
	Autostart *bool `json:"autostart,omitempty"`
	// ReadyPort is the guest port start_process waits for before it
	// reports the process started.
	ReadyPort int `json:"ready_port,omitempty"`
	// ConfirmAutostart is the caller's assertion that a human agreed to this
	// process running unattended on every boot of a persistent environment.
	// The daemon requires it before it will ARM autostart on such a box, and
	// the check lives here rather than in the CLI and the MCP server because
	// a socket client is a socket client: one enforcement point, like the
	// digest check the MCP server does server-side. Disarming needs nothing.
	ConfirmAutostart bool `json:"confirm_autostart,omitempty"`
	// Lines bounds a process_logs reply.
	Lines int `json:"lines,omitempty"`
	// Keep asks a stop to leave the session dir in place — the workspace,
	// the recorded processes, and a persistent environment's disk — because
	// the caller is about to boot from it again. `sandbox update` is the only
	// thing that sets it: for a persistent environment a stop already keeps
	// the dir, and for an ephemeral one this is the difference between
	// "restarted under a new policy" and "deleted".
	Keep bool `json:"keep,omitempty"`
}

type frame struct {
	OK    bool   `json:"ok,omitempty"`
	State *State `json:"state,omitempty"`

	Stream string `json:"stream,omitempty"` // "stdout" or "stderr"
	Data   []byte `json:"data,omitempty"`

	// Files is a list_files reply.
	Files []FileEntry `json:"files,omitempty"`
	// Processes is a list_processes / start_process / stop_process reply.
	Processes []ProcessStatus `json:"processes,omitempty"`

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
	st.StopReason = ""
	if err := SaveState(root, st); err != nil {
		return fail(err)
	}

	d := &daemon{
		ctx:      ctx,
		root:     root,
		inst:     inst,
		state:    st,
		appDir:   appDir,
		execs:    newExecQueue(),
		activity: make(chan struct{}, 1),
		stop:     make(chan struct{}),
	}
	// Whatever this environment is supposed to be running comes back before
	// the socket does, so a resumed box is serving again by the time the
	// client that resumed it gets an answer.
	d.startAutostartProcesses()

	fmt.Printf("[session %s] ready\n", name)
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
			// Idle means nothing is happening — not merely that no client
			// has spoken to us. A box quietly serving traffic on a forwarded
			// port looked exactly like an abandoned one, and got shut down
			// under the process it existed to run.
			if running, names := d.anyRunning(); running {
				fmt.Printf("[session %s] no client for %s, but %s still running — staying up\n",
					name, idle, strings.Join(names, ", "))
				timer.Reset(idle)
				continue
			}
			fmt.Printf("[session %s] idle for %s, stopping\n", name, idle)
			d.shutdown(ln, StopIdle)
			return nil
		case <-ageCh:
			// A hard cap stays hard: work in the box does not extend it.
			fmt.Printf("[session %s] max lifetime %s reached, stopping\n", name, spec.MaxAge())
			d.shutdown(ln, StopMaxAge)
			return nil
		case <-d.stop:
			fmt.Printf("[session %s] stop requested\n", name)
			d.shutdown(ln, StopRequested)
			return nil
		case <-ctx.Done():
			fmt.Printf("[session %s] terminating\n", name)
			d.shutdown(ln, StopTerminated)
			return nil
		}
	}
}

type daemon struct {
	ctx      context.Context
	root     string
	inst     sandbox.Instance
	appDir   string     // host dir mounted at /app: repo dir or workspace
	execs    *execQueue // one agent command at a time, and it says who holds it
	stateMu  sync.Mutex // guards state, which pause/resume mutate while clients read it
	state    *State
	paused   bool
	keep     bool // a stop that must leave the session dir behind (an update)
	activity chan struct{}
	stopOnce sync.Once
	stop     chan struct{}
}

// execQueue serialises the commands an agent asks for — one at a time keeps
// output coherent and the backend's provision→run firewall transition
// unraced — and remembers what holds it, so a caller that has to wait is told
// what for. A silent hang is the fault; queueing is not, because a genuinely
// long foreground command (pytest, a build) legitimately makes others wait.
type execQueue struct {
	sem    chan struct{}
	mu     sync.Mutex
	holder string
	since  time.Time
}

func newExecQueue() *execQueue { return &execQueue{sem: make(chan struct{}, 1)} }

// acquire takes the queue for shell. When it is free this is immediate; when
// it is not, busy is called once with what holds it and for how long, and the
// wait then runs until the queue frees or ctx ends (the client hanging up or
// timing out is what cancels it).
func (q *execQueue) acquire(ctx context.Context, shell string, busy func(holder string, held time.Duration)) error {
	select {
	case q.sem <- struct{}{}:
	default:
		if holder, held := q.holding(); holder != "" && busy != nil {
			busy(holder, held)
		}
		select {
		case q.sem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	q.mu.Lock()
	q.holder, q.since = shell, time.Now()
	q.mu.Unlock()
	return nil
}

func (q *execQueue) release() {
	q.mu.Lock()
	q.holder, q.since = "", time.Time{}
	q.mu.Unlock()
	<-q.sem
}

func (q *execQueue) holding() (string, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.holder == "" {
		return "", 0
	}
	return q.holder, time.Since(q.since)
}

// summarise renders a command line for an error or a notice: one line, and
// short enough to read.
func summarise(shell string) string {
	s := strings.Join(strings.Fields(shell), " ")
	if len(s) > 80 {
		s = s[:77] + "…"
	}
	return s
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
// concurrent status change (or a process being recorded).
func (d *daemon) snapshot() *State {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	st := *d.state
	st.Processes = append([]ManagedProcess(nil), d.state.Processes...)
	return &st
}

// shutdown closes the listener and tears the VM down (the deferred
// inst.Close in RunDaemon does it again; Close is idempotent). An
// ephemeral session then removes its whole state dir — a cleanly stopped
// session leaves nothing behind. A persistent environment keeps its dir:
// the guest disk, the workspace and the approved spec are the environment,
// and `sandbox resume` re-attaches to them.
//
// reason outlives the log tail. "It was working last night and now it is
// off" needs an answer from `sandbox list`, not from a log grep — and for an
// environment whose job was to keep something running, it is the first thing
// anyone asks.
func (d *daemon) shutdown(ln net.Listener, reason string) {
	ln.Close()
	d.inst.Close(context.WithoutCancel(d.ctx))
	name := d.state.Spec.Name
	// An update's stop is the exception: the box is coming straight back under
	// a newly approved policy, and the dir is what it comes back from. For an
	// ephemeral session that dir holds the /app workspace and the record of
	// its processes — deleting them here would make an edit to the policy an
	// unannounced way to lose the files the session was working on.
	keeping := d.keeping()
	if keeping {
		reason = StopForUpdate
	}
	if !d.state.Spec.Persist && !keeping {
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
	d.state.StopReason = reason
	if err := SaveState(d.root, d.state); err != nil {
		fmt.Printf("[session %s] recording stopped state: %v\n", name, err)
	}
	if d.state.Spec.Persist {
		fmt.Printf("[session %s] parked (%s) — disk kept in %s\n", name, reason, VMDir(d.root, name))
	} else {
		// No disk to name: what survives here is the workspace and the
		// bookkeeping, and only until the update boots from them again.
		fmt.Printf("[session %s] stopped (%s) — workspace and process records kept in %s\n", name, reason, Dir(d.root, name))
	}
}

// keeping and setKeep carry the one bit a stop request can change about how
// the shutdown behaves.
func (d *daemon) keeping() bool {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	return d.keep
}

func (d *daemon) setKeep() {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	d.keep = true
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
		go d.handle(conn)
	}
}

// opEntry is one socket op: its handler, and whether serving it counts as
// activity for the idle timer.
type opEntry struct {
	// activity marks the ops that mean someone is working with the box —
	// running commands, moving files, bringing it back — as opposed to
	// merely observing it. Observation must not keep a session alive:
	// classifying a status poll as activity hands any client that polls a
	// keep-alive it never asked for, and classifying real work as
	// observation shuts the box under an agent mid-task. The judgement
	// call in the middle is the file reads: an agent reading results out
	// of /app for 40 minutes is working, so read_file and list_files
	// count. Pausing and walking away should not keep a box alive, so
	// pause does not.
	activity bool
	handle   func(d *daemon, conn net.Conn, enc *lockedEncoder, req request)
}

// opTable is the whole dispatch: every op the daemon serves, in one place,
// each with its idle-timer classification beside its handler so the two
// cannot drift apart. Adding an op means deciding, here, whether it is work
// or observation.
var opTable = map[string]opEntry{
	"ping":   {activity: false, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, _ request) { d.ping(enc) }},
	"stop":   {activity: false, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) { d.stopRequested(enc, req.Keep) }},
	"pause":  {activity: false, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, _ request) { d.pause(enc) }},
	"resume": {activity: true, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, _ request) { d.resume(enc) }},
	"exec": {activity: true, handle: func(d *daemon, conn net.Conn, enc *lockedEncoder, req request) {
		d.execOne(conn, enc, req.Shell)
	}},
	"install": {activity: true, handle: func(d *daemon, conn net.Conn, enc *lockedEncoder, req request) {
		d.installPackages(conn, enc, req.Packages)
	}},
	"write_file": {activity: true, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) {
		d.writeFile(enc, req.Path, req.Data)
	}},
	"read_file": {activity: true, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) {
		d.readFile(enc, req.Path)
	}},
	"list_files": {activity: true, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) {
		d.listFiles(enc, req.Path)
	}},
	"start_process": {activity: true, handle: func(d *daemon, conn net.Conn, enc *lockedEncoder, req request) {
		d.startProcess(conn, enc, req.Process, req.Shell, req.Autostart, req.ReadyPort, req.ConfirmAutostart)
	}},
	"stop_process": {activity: true, handle: func(d *daemon, conn net.Conn, enc *lockedEncoder, req request) {
		d.stopProcess(conn, enc, req.Process)
	}},
	"restart_process": {activity: true, handle: func(d *daemon, conn net.Conn, enc *lockedEncoder, req request) {
		d.restartProcess(conn, enc, req.Process)
	}},
	"edit_process": {activity: true, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) {
		d.editProcess(enc, req.Process, req.Shell, req.Autostart, req.ReadyPort, req.ConfirmAutostart)
	}},
	"list_processes": {activity: false, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, _ request) {
		d.listProcesses(enc)
	}},
	"process_logs": {activity: false, handle: func(d *daemon, _ net.Conn, enc *lockedEncoder, req request) {
		d.processLogs(enc, req.Process, req.Lines)
	}},
}

func (d *daemon) handle(conn net.Conn) {
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var req request
	if err := dec.Decode(&req); err != nil {
		return
	}
	enc := &lockedEncoder{enc: json.NewEncoder(conn)}

	entry, ok := opTable[req.Op]
	if !ok {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("unknown op %q", req.Op)})
		return
	}
	if entry.activity {
		// Touched on the way in AND the way out: a long exec's whole
		// duration is activity, not idle time.
		d.touch()
		defer d.touch()
	}
	entry.handle(d, conn, enc, req)
}

func (d *daemon) ping(enc *lockedEncoder) {
	enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
}

func (d *daemon) stopRequested(enc *lockedEncoder, keep bool) {
	// Recorded before the stop is signalled, so the shutdown that reads it
	// cannot race the request that asked for it.
	if keep {
		d.setKeep()
	}
	enc.Encode(frame{OK: true, Done: true})
	d.stopOnce.Do(func() { close(d.stop) })
}

// pause suspends the guest. It takes the exec queue so a command already in
// flight finishes first: freezing the guest under a running exec would
// hang the client holding it with no way to tell why. Managed processes are
// suspended with everything else — a paused box runs nothing.
func (d *daemon) pause(enc *lockedEncoder) {
	if err := d.execs.acquire(d.ctx, "(pause)", nil); err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	defer d.execs.release()
	if !d.isPaused() {
		if err := d.inst.Pause(d.ctx); err != nil {
			enc.Encode(frame{Done: true, Error: err.Error()})
			return
		}
		d.setPaused(true)
		d.setStatus(StatusPaused)
		fmt.Printf("[session %s] paused\n", d.state.Spec.Name)
	}
	enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
}

// resume restarts a paused guest, and is a no-op on a running one — a
// client that has lost track of the state can always call it.
func (d *daemon) resume(enc *lockedEncoder) {
	if err := d.execs.acquire(d.ctx, "(resume)", nil); err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	defer d.execs.release()
	if d.isPaused() {
		if err := d.inst.Resume(d.ctx); err != nil {
			enc.Encode(frame{Done: true, Error: err.Error()})
			return
		}
		d.setPaused(false)
		d.setStatus(StatusReady)
		fmt.Printf("[session %s] resumed\n", d.state.Spec.Name)
	}
	enc.Encode(frame{OK: true, State: d.snapshot(), Done: true})
}

func (d *daemon) isPaused() bool {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	return d.paused
}

func (d *daemon) setPaused(v bool) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	d.paused = v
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
	// the command instead of wedging the session behind the queue forever.
	// The backend takes the whole process tree with it, so nothing the
	// command started outlives the cancellation.
	execCtx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	go func() {
		io.Copy(io.Discard, conn) // returns when the peer closes
		cancel()
	}()

	// Queueing behind another command is legitimate; being told nothing
	// about it is not. The notice goes out before the wait, so even a client
	// that gives up on its own timeout has something to report.
	name := d.state.Spec.Name
	if err := d.execs.acquire(execCtx, shell, func(holder string, held time.Duration) {
		enc.Encode(frame{Stream: "stderr", Data: []byte(fmt.Sprintf(
			"[runanywhere] another command is running in session %q (started %s ago: %s) — this one is queued behind it\n",
			name, held.Round(time.Second), summarise(holder)))})
	}); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("waiting for session %q: %v", name, err)})
		return
	}
	defer d.execs.release()

	// A paused guest runs nothing; say so instead of blocking on a VM
	// whose vCPUs are stopped.
	if d.isPaused() {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q is paused — run `sandbox resume %s` first", name, name)})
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

// The managed-process ops. A process is not a grant — it runs the commands
// an exec could already run, under the same approved policy — so nothing
// here consults the digest or the approval summary. What it adds is the
// record: a name, a log of its own, a status the guest can be asked for, an
// off switch, and (opt-in) a place in the environment's next boot.

// startProcess launches a supervised process and records it. The launch is
// the only part that takes the exec queue: a process that kept the queue
// would leave the session with no lane for the commands an agent runs
// against it, which is the whole reason `nohup … &` inside an exec is the
// wrong shape.
func (d *daemon) startProcess(conn net.Conn, enc *lockedEncoder, name, command string, autostart *bool, readyPort int, confirmAutostart bool) {
	if err := ValidateProcessName(name); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	session := d.state.Spec.Name
	recorded := d.process(name)
	if command == "" {
		// Restart by name: the recorded command is what "start" means once
		// a process exists, which is what an on/off switch needs.
		if recorded == nil {
			enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
				"no process named %q in session %q — pass the command to run it for the first time", name, session)})
			return
		}
		command = recorded.Command
	}
	if strings.TrimSpace(command) == "" {
		enc.Encode(frame{Done: true, Exit: -1, Error: "empty process command"})
		return
	}
	if d.isPaused() {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q is paused — run `sandbox resume %s` first", session, session)})
		return
	}
	if live, _, err := d.probeProcesses([]string{name}); err == nil {
		if _, up := live[name]; up {
			enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
				"process %q is already running in session %q — stop it first, or start it under another name", name, session)})
			return
		}
	}

	proc := ManagedProcess{
		Name:      name,
		Command:   command,
		ReadyPort: readyPort,
		LogPath:   ProcessLogPath(name),
		Started:   time.Now(),
	}
	// Restarting keeps what the process was recorded with, for every field
	// the caller did not speak about. "start" on a process that already
	// exists is an on/off switch, and a switch that quietly returns a
	// DIFFERENT process is worse than one that refuses: dropping autostart
	// here meant a crashed server brought back by name stopped coming back
	// on the next boot, with nothing said and only `process list`'s missing
	// tag to notice it by.
	if recorded != nil {
		proc.Autostart = recorded.Autostart
		if readyPort == 0 {
			proc.ReadyPort = recorded.ReadyPort
		}
	}
	// An explicit choice always wins — including an explicit false, which is
	// the only way to switch autostart off without discarding the process.
	// That is why this argument is a pointer: for a bool, "not passed" and
	// "passed as false" are the same value, and one of them must not silently
	// undo a setting the human was asked about.
	if autostart != nil {
		proc.Autostart = *autostart
	}
	if err := d.checkAutostart(recorded, proc, confirmAutostart); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	execCtx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	go func() {
		io.Copy(io.Discard, conn)
		cancel()
	}()
	if err := d.execs.acquire(execCtx, "(start process "+name+")", nil); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	code, out, err := d.runGuestCommand(execCtx, launchScript(proc))
	d.execs.release()
	switch {
	case err != nil:
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("starting process %q: %v", name, err)})
		return
	case code != 0:
		// It did not survive its first second. The log is the only place
		// that says why, and the caller should not have to go looking.
		_, logs, _ := d.runControl(d.ctx, logScript(name, 20))
		enc.Encode(frame{Done: true, Exit: code, Error: fmt.Sprintf(
			"process %q exited immediately (launch status %d); its log says:\n%s%s",
			name, code, strings.TrimSpace(out), tailBlock(logs))})
		return
	}
	d.recordProcess(proc)
	fmt.Printf("[session %s] process %q started: %s\n", session, name, summarise(command))
	// Recorded before the readiness wait: it IS running, whatever the port
	// does next, and a caller told otherwise could not stop it by name.
	if err := d.waitReady(execCtx, proc); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	enc.Encode(frame{OK: true, Done: true, Processes: []ProcessStatus{{
		ManagedProcess: proc, State: ProcRunning,
	}}})
}

// waitReady blocks until the process is listening on the port it declared.
// A process with no declared port is ready as soon as it is running — there
// is nothing else to wait for that does not need per-framework knowledge.
func (d *daemon) waitReady(ctx context.Context, proc ManagedProcess) error {
	if proc.ReadyPort <= 0 {
		return nil
	}
	code, _, err := d.runControl(ctx, readyScript(proc.ReadyPort))
	if err != nil {
		return fmt.Errorf("waiting for process %q to listen on port %d: %w", proc.Name, proc.ReadyPort, err)
	}
	if code != 0 {
		_, logs, _ := d.runControl(d.ctx, logScript(proc.Name, 20))
		return fmt.Errorf("process %q is running but nothing was listening on port %d after %ds — it is still up (stop_process %q to take it down); its log says:%s",
			proc.Name, proc.ReadyPort, readyWaitSeconds, proc.Name, tailBlock(logs))
	}
	fmt.Printf("[session %s] process %q is listening on port %d\n", d.state.Spec.Name, proc.Name, proc.ReadyPort)
	return nil
}

// stopProcess takes a process down and remembers that it was on purpose, so
// the next boot leaves it down. The record stays: `list` still shows it, and
// starting it again needs only its name.
func (d *daemon) stopProcess(conn net.Conn, enc *lockedEncoder, name string) {
	if err := ValidateProcessName(name); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	session := d.state.Spec.Name
	proc := d.process(name)
	if proc == nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("no process named %q in session %q", name, session)})
		return
	}
	if d.isPaused() {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q is paused — run `sandbox resume %s` first", session, session)})
		return
	}
	execCtx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	go func() {
		io.Copy(io.Discard, conn)
		cancel()
	}()
	if err := d.execs.acquire(execCtx, "(stop process "+name+")", nil); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	_, out, err := d.runGuestCommand(execCtx, stopScript(name))
	d.execs.release()
	if err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("stopping process %q: %v%s", name, err, tailBlock(out))})
		return
	}
	proc.Stopped = true
	proc.StoppedAt = time.Now()
	d.recordProcess(*proc)
	fmt.Printf("[session %s] process %q stopped\n", session, name)
	enc.Encode(frame{OK: true, Done: true, Processes: []ProcessStatus{{
		ManagedProcess: *proc, State: ProcStopped,
	}}})
}

// checkAutostart is the one piece of ceremony a managed process has.
//
// A process grants nothing — it runs what an exec could already run — and
// nothing about it belongs in the digest. Autostart on a persistent
// environment is the exception the approval screen already names: agent-authored
// code that runs on every boot with nobody watching. Arming that is the single
// process decision a human should have been asked about, so the daemon requires
// the caller to say the human agreed. Disarming, editing a command, and every
// process on an ephemeral session need nothing: an ephemeral box has no next
// boot to replay anything on.
func (d *daemon) checkAutostart(recorded *ManagedProcess, next ManagedProcess, confirmed bool) error {
	arming := next.Autostart && (recorded == nil || !recorded.Autostart)
	if !arming || !d.state.Spec.Persist || confirmed {
		return nil
	}
	name := d.state.Spec.Name
	return fmt.Errorf("arming autostart for process %q would make it run on every boot of the persistent environment %q, unattended — ask the human to approve that, then repeat this with confirm_autostart (CLI: --confirm-autostart). Without autostart the process still runs now; it just will not come back by itself",
		next.Name, name)
}

// restartProcess takes a process down and brings it straight back up with
// whatever it is recorded with now.
//
// This is the apply step for a change to the code inside the box: a file
// written into /app, a command edited by editProcess, a dependency installed —
// none of it reaches a server that is already running, because the server is
// still the process that started before the change. Stop-then-start did this
// already, in two round trips, with a window where `list` showed the process
// deliberately stopped and an autostart replay would have skipped it on the
// next boot. One op keeps the intent intact: a restarted process is running,
// not stopped-then-started.
func (d *daemon) restartProcess(conn net.Conn, enc *lockedEncoder, name string) {
	if err := ValidateProcessName(name); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	session := d.state.Spec.Name
	proc := d.process(name)
	if proc == nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"no process named %q in session %q — `start_process` runs one for the first time", name, session)})
		return
	}
	if d.isPaused() {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"session %q is paused — run `sandbox resume %s` first", session, session)})
		return
	}
	execCtx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	go func() {
		io.Copy(io.Discard, conn)
		cancel()
	}()
	if err := d.execs.acquire(execCtx, "(restart process "+name+")", nil); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	// Down, then up, under one hold on the queue: a command arriving in
	// between would see the box with neither the old process nor the new one.
	_, out, err := d.runGuestCommand(execCtx, stopScript(name))
	if err != nil {
		d.execs.release()
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("stopping process %q to restart it: %v%s", name, err, tailBlock(out))})
		return
	}
	restarted := *proc
	restarted.Started = time.Now()
	// A restart is the off switch being un-flipped: a process stopped on
	// purpose and then restarted is running on purpose, and must come back on
	// the next boot if that is what it was armed to do.
	restarted.Stopped = false
	restarted.StoppedAt = time.Time{}
	code, out, err := d.runGuestCommand(execCtx, launchScript(restarted))
	d.execs.release()
	switch {
	case err != nil:
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf("restarting process %q: %v", name, err)})
		return
	case code != 0:
		// It went down and did not come back. The record still says it is
		// stopped-on-purpose=false, which is honest: nobody asked for it to be
		// off, it failed to start.
		restarted.Started = time.Time{}
		d.recordProcess(restarted)
		_, logs, _ := d.runControl(d.ctx, logScript(name, 20))
		enc.Encode(frame{Done: true, Exit: code, Error: fmt.Sprintf(
			"process %q was stopped but did not come back (launch status %d); its log says:\n%s%s",
			name, code, strings.TrimSpace(out), tailBlock(logs))})
		return
	}
	d.recordProcess(restarted)
	fmt.Printf("[session %s] process %q restarted: %s\n", session, name, summarise(restarted.Command))
	if err := d.waitReady(execCtx, restarted); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	enc.Encode(frame{OK: true, Done: true, Processes: []ProcessStatus{{
		ManagedProcess: restarted, State: ProcRunning,
	}}})
}

// editProcess changes what a process IS without touching what is running.
//
// start_process already overrides a recorded command, but only by running it,
// which is the wrong shape twice over: it cannot edit a process that is
// currently up (it refuses, correctly — two copies of a server is not what
// anyone meant), and it cannot describe a change that should take effect on
// the next boot rather than now. An edit is the record; restart_process is the
// apply. Splitting them is also what makes the reply able to say, plainly,
// that the process still running is the old one.
func (d *daemon) editProcess(enc *lockedEncoder, name, command string, autostart *bool, readyPort int, confirmAutostart bool) {
	if err := ValidateProcessName(name); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	session := d.state.Spec.Name
	recorded := d.process(name)
	if recorded == nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"no process named %q in session %q — `start_process` runs one for the first time", name, session)})
		return
	}
	if command == "" && autostart == nil && readyPort == 0 {
		enc.Encode(frame{Done: true, Exit: -1, Error: fmt.Sprintf(
			"nothing to change about process %q — pass a command, --ready-port, or --autostart", name)})
		return
	}
	next := *recorded
	if command != "" {
		if strings.TrimSpace(command) == "" {
			enc.Encode(frame{Done: true, Exit: -1, Error: "empty process command"})
			return
		}
		next.Command = command
	}
	// A ready port of 0 means "not mentioned", as it does on a restart by
	// name; -1 is how a caller asks for no readiness wait at all.
	switch {
	case readyPort < 0:
		next.ReadyPort = 0
	case readyPort > 0:
		next.ReadyPort = readyPort
	}
	if autostart != nil {
		next.Autostart = *autostart
	}
	if err := d.checkAutostart(recorded, next, confirmAutostart); err != nil {
		enc.Encode(frame{Done: true, Exit: -1, Error: err.Error()})
		return
	}
	d.recordProcess(next)
	fmt.Printf("[session %s] process %q edited: %s (autostart %v, ready port %d)\n",
		session, name, summarise(next.Command), next.Autostart, next.ReadyPort)

	// What is running right now is still the old process. Reporting its live
	// state — rather than assuming — is what tells the caller whether a
	// restart is owed.
	state := ProcStopped
	if live, probed, err := d.probeProcesses([]string{name}); err == nil {
		switch _, up := live[name]; {
		case up:
			state = ProcRunning
		case next.Stopped:
			state = ProcStopped
		case !probed:
			state = ProcUnknown
		default:
			state = ProcExited
		}
	}
	enc.Encode(frame{OK: true, Done: true, Processes: []ProcessStatus{{
		ManagedProcess: next, State: state,
	}}})
}

// listProcesses answers "is it running?" — the question that used to cost an
// exec the caller had to know to write, on a queue that may already be busy.
func (d *daemon) listProcesses(enc *lockedEncoder) {
	procs := d.processes()
	if len(procs) == 0 {
		enc.Encode(frame{OK: true, Done: true})
		return
	}
	names := make([]string, len(procs))
	for i, p := range procs {
		names[i] = p.Name
	}
	live, probed, err := d.probeProcesses(names)
	if err != nil {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("asking the guest about its processes: %v", err)})
		return
	}
	statuses := make([]ProcessStatus, 0, len(procs))
	for _, p := range procs {
		st := ProcessStatus{ManagedProcess: p, State: ProcStopped}
		switch pid, up := live[p.Name]; {
		case up:
			st.State, st.PID = ProcRunning, pid
		case p.Stopped:
			st.State = ProcStopped
		case !probed:
			st.State = ProcUnknown
		default:
			// Nobody stopped it and it is gone: it crashed or it finished.
			// Recording the intent separately from the probe is what makes
			// that distinguishable at all.
			st.State = ProcExited
		}
		statuses = append(statuses, st)
	}
	enc.Encode(frame{OK: true, Done: true, Processes: statuses})
}

// processLogs tails a process's own log. `sandbox logs` is the daemon's
// transcript — boot progress plus every command interleaved — which is
// exactly what you cannot read a server's output out of.
func (d *daemon) processLogs(enc *lockedEncoder, name string, lines int) {
	if err := ValidateProcessName(name); err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	if d.process(name) == nil {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("no process named %q in session %q", name, d.state.Spec.Name)})
		return
	}
	if d.isPaused() {
		enc.Encode(frame{Done: true, Error: fmt.Sprintf("session %q is paused — resume it to read process logs", d.state.Spec.Name)})
		return
	}
	_, out, err := d.runControl(d.ctx, logScript(name, lines))
	if err != nil {
		enc.Encode(frame{Done: true, Error: err.Error()})
		return
	}
	enc.Encode(frame{OK: true, Done: true, Data: []byte(out)})
}

// probeProcesses asks the guest which of names are up. The second return
// reports whether the guest actually answered: "the probe failed" and "the
// process is down" must not look the same to a caller.
func (d *daemon) probeProcesses(names []string) (map[string]int, bool, error) {
	if len(names) == 0 {
		return map[string]int{}, true, nil
	}
	if d.isPaused() {
		// A paused box runs nothing and answers nothing; its processes are
		// suspended rather than gone, so claim neither.
		return map[string]int{}, false, nil
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	_, out, err := d.runControl(ctx, statusScript(names))
	if err != nil {
		return nil, false, err
	}
	return parseStatus(out), true, nil
}

// runControl runs a RunAnywhere-authored control command in the guest
// OUTSIDE the exec queue: a liveness probe, a log tail. That is deliberate —
// "is my process running?" and "what did it print?" must stay answerable
// while the queue is busy, which is precisely when they are asked. These
// commands take no agent input beyond a name the validator has already
// restricted, reach no network, and change nothing.
func (d *daemon) runControl(ctx context.Context, script string) (int, string, error) {
	return d.runGuestCommand(ctx, script)
}

// runGuestCommand runs one RunAnywhere-authored command and captures its
// output instead of streaming it: the caller reports it as part of an
// answer, not as a transcript.
func (d *daemon) runGuestCommand(ctx context.Context, script string) (int, string, error) {
	var out strings.Builder
	code, err := d.inst.Exec(ctx, sandbox.Command{
		Shell:  script,
		Phase:  sandbox.PhaseRun,
		Stdout: &out,
		Stderr: &out,
	})
	return code, out.String(), err
}

// startAutostartProcesses replays the environment's processes on a boot. It
// runs after provisioning, before the socket serves, so a resumed box is
// serving again by the time `sandbox resume` returns.
//
// This is the one place where code an agent wrote AFTER the human approved
// the policy runs with nobody watching. It widens nothing — a process reaches
// exactly what the approved policy allows — but it is a new fact about the
// environment, so it is opt-in per process, it is named on the approval
// screen of any persistent environment, and every boot says out loud what it
// brought back.
func (d *daemon) startAutostartProcesses() {
	name := d.state.Spec.Name
	for _, p := range d.processes() {
		if !p.Autostart || p.Stopped {
			continue
		}
		fmt.Printf("[session %s] restarting managed process %q: %s\n", name, p.Name, summarise(p.Command))
		p.Started = time.Now()
		code, out, err := d.runGuestCommand(d.ctx, launchScript(p))
		switch {
		case err != nil:
			fmt.Printf("[session %s] process %q did not restart: %v\n", name, p.Name, err)
		case code != 0:
			fmt.Printf("[session %s] process %q did not restart (status %d)%s\n", name, p.Name, code, tailBlock(out))
		default:
			d.recordProcess(p)
			if err := d.waitReady(d.ctx, p); err != nil {
				// Not fatal: it is running, and a boot must not hang on a
				// port that may never open.
				fmt.Printf("[session %s] %v\n", name, err)
			}
		}
	}
}

// anyRunning reports whether the box still has work in it, and what. The idle
// timer asks this before shutting an environment down: idle has to mean "no
// client contact AND nothing running", not "no client contact", or a box
// whose entire job is to keep serving is killed for doing it.
func (d *daemon) anyRunning() (bool, []string) {
	procs := d.processes()
	names := make([]string, 0, len(procs))
	for _, p := range procs {
		if !p.Stopped {
			names = append(names, p.Name)
		}
	}
	live, _, err := d.probeProcesses(names)
	if err != nil {
		// The guest could not be asked. Keeping the box up on a failed probe
		// is the safe way to be wrong: the alternative kills a process that
		// may well be running, and max-age still caps the box either way.
		return len(names) > 0, names
	}
	var running []string
	for _, n := range names {
		if _, up := live[n]; up {
			running = append(running, n)
		}
	}
	return len(running) > 0, running
}

// process returns a copy of one recorded process, or nil.
func (d *daemon) process(name string) *ManagedProcess {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if i := findProcess(d.state.Processes, name); i >= 0 {
		p := d.state.Processes[i]
		return &p
	}
	return nil
}

// processes copies the recorded list, so a reply never races a launch.
func (d *daemon) processes() []ManagedProcess {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	return append([]ManagedProcess(nil), d.state.Processes...)
}

// recordProcess writes one process into state.json, replacing any earlier
// record of the same name. The record is what survives the daemon.
func (d *daemon) recordProcess(p ManagedProcess) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if i := findProcess(d.state.Processes, p.Name); i >= 0 {
		d.state.Processes[i] = p
	} else {
		d.state.Processes = append(d.state.Processes, p)
	}
	if err := SaveState(d.root, d.state); err != nil {
		fmt.Printf("[session %s] recording process %s: %v\n", d.state.Spec.Name, p.Name, err)
	}
}

// tailBlock formats captured guest output for an error message, or nothing
// when there was none.
func tailBlock(out string) string {
	if strings.TrimSpace(out) == "" {
		return ""
	}
	return "\n" + strings.TrimSpace(out)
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
