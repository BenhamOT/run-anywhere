//go:build linux

package linuxns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"runanywhere/internal/egress"
	"runanywhere/internal/sandbox"
)

const (
	// proxyPort and socksPort are where init serves egress inside the
	// sandbox. Fixed numbers are safe here in a way they would not be on a
	// shared host: the sandbox's network namespace is its own, init binds
	// them before any other process exists in it, and nothing outside can
	// see them.
	proxyPort = 3128
	socksPort = 1080

	// bootTimeout covers building the root and pivoting into it. There is
	// no kernel to boot and no image to convert, so this is generous.
	bootTimeout = 2 * time.Minute
	// egressDialTimeout bounds one outbound connection on the sandbox's
	// behalf, including the DNS lookup for it.
	egressDialTimeout = 30 * time.Second
	// killGrace bounds waiting for a cancelled command to die.
	killGrace = 5 * time.Second
	// shutdownGrace is how long Close waits for init to exit on its own
	// after the control connection closes, before killing it.
	shutdownGrace = 5 * time.Second
	// outputDrainGrace is how long an exec keeps copying output after the
	// command's exit status has arrived, restarted on every write. It
	// bounds how long a process that inherited the pipes may delay a
	// command that already finished — not how much a command may print.
	outputDrainGrace = 500 * time.Millisecond
)

func newPlatformBackend() sandbox.Backend { return &backend{} }

type backend struct{}

func (b *backend) Name() string { return "linux-rootless" }

// Available reports whether this kernel will let an ordinary user build the
// namespaces this backend needs.
//
// The checks are the ones that fail on real machines, and each error says
// what to do about it: an agent that reads "run this sysctl" can pass that
// on to its operator, where "operation not permitted" from deep inside a
// clone() cannot be acted on by anyone.
func (b *backend) Available(ctx context.Context) error {
	if os.Geteuid() == 0 {
		return nil // real root needs none of the unprivileged paths
	}
	if v, err := readSysctl("/proc/sys/user/max_user_namespaces"); err == nil && v == "0" {
		return errors.New("user namespaces are disabled on this machine (user.max_user_namespaces is 0) — RunAnywhere's Linux sandbox needs them; ask an administrator to run: sysctl -w user.max_user_namespaces=15000")
	}
	if v, err := readSysctl("/proc/sys/kernel/unprivileged_userns_clone"); err == nil && v == "0" {
		return errors.New("unprivileged user namespaces are disabled on this machine (kernel.unprivileged_userns_clone is 0) — RunAnywhere's Linux sandbox needs them; ask an administrator to run: sysctl -w kernel.unprivileged_userns_clone=1")
	}
	// Ubuntu 24.04 and later ship this on by default, which makes it the
	// single most likely reason this backend refuses to start.
	if v, err := readSysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil && v == "1" {
		return errors.New("this machine's AppArmor policy blocks unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns is 1, the default on Ubuntu 24.04+) — RunAnywhere's Linux sandbox needs them; ask an administrator to run: sysctl -w kernel.apparmor_restrict_unprivileged_userns=0")
	}
	return nil
}

func readSysctl(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (b *backend) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	cacheDir = filepath.Join(cacheDir, "runanywhere")
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	base, err := ensureBaseRootfs(ctx, cacheDir, logf)
	if err != nil {
		return nil, err
	}

	// A spec that names a StateDir owns that directory: the instance's
	// writable layer is built into it once and re-attached to on every boot
	// after, and Close leaves it behind. Without one the instance is
	// ephemeral and gets a throwaway directory that Close deletes.
	persist := spec.StateDir != ""
	instanceDir := spec.StateDir
	if !persist {
		instanceDir = filepath.Join(cacheDir, "ns", instanceName(spec.AppName))
	}
	upper := filepath.Join(instanceDir, "upper")
	if persist {
		if _, err := os.Stat(upper); err == nil {
			logf("Re-attaching to the existing sandbox layer in %s…", instanceDir)
		}
	}

	logf("Starting sandbox…")
	inst, err := newInstance(ctx, instanceOptions{
		spec:    spec,
		lower:   base,
		upper:   upper,
		work:    filepath.Join(instanceDir, "work"),
		merged:  filepath.Join(instanceDir, "merged"),
		dir:     instanceDir,
		persist: persist,
		logf:    logf,
	})
	if err != nil {
		if !persist {
			os.RemoveAll(instanceDir)
		}
		return nil, err
	}
	logf("Sandbox ready.")
	return inst, nil
}

type instanceOptions struct {
	spec sandbox.Spec
	// lower is the shared base tree. upper and work make this instance's
	// own layer over it; an empty upper means the base tree is used
	// directly, read-write, which is how the base itself is prepared.
	lower, upper, work, merged string
	dir                        string
	persist                    bool
	logf                       func(string, ...any)
}

type instance struct {
	spec    sandbox.Spec
	peer    *peer
	proc    *os.Process
	dir     string
	persist bool
	logf    func(string, ...any)
	proxy   proxyEnv

	// provision and run are the two allowlists the approved policy defines.
	// They are computed once, from NetworkPolicy.EgressFor, so the backend
	// cannot disagree with the approval screen about what a phase reaches.
	provision, run egress.Policy

	// mu guards the lockdown latch, the freeze flag and the forwarder list.
	mu sync.Mutex
	// runPhase latches on the first run-phase command and is never lifted:
	// once agent code has run, the provisioning hosts are gone for the rest
	// of the instance's life.
	runPhase   bool
	frozen     bool
	forwarders []*forwarder

	closeOnce sync.Once
}

// newInstance starts the sandbox: fork the init into fresh namespaces, hand
// it the root to build, and wait for it to say it is inside.
func newInstance(ctx context.Context, opts instanceOptions) (*instance, error) {
	provision, err := opts.spec.Network.EgressFor(sandbox.PhaseProvision)
	if err != nil {
		return nil, err
	}
	run, err := opts.spec.Network.EgressFor(sandbox.PhaseRun)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{opts.dir, opts.merged} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}

	conn, child, err := controlPair()
	if err != nil {
		return nil, err
	}
	defer child.Close()

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer devNull.Close()

	// The single uid/gid mapping is what makes this rootless: the host user
	// becomes uid 0 inside, which is enough to mount and to own the
	// approved repo dir's files, and is nothing at all outside. It also
	// needs no setuid helper — a range would require newuidmap, which is
	// exactly the kind of thing the user is not being asked to install.
	proc, err := os.StartProcess("/proc/self/exe", []string{"runanywhere", InitArg}, &os.ProcAttr{
		Files: []*os.File{devNull, os.Stderr, os.Stderr, child},
		Sys: &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID |
				unix.CLONE_NEWNET | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
			UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			GidMappingsEnableSetgroups: false,
			// A sandbox must not outlive the process that owns it.
			Pdeathsig: syscall.SIGKILL,
		},
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("starting the sandbox init: %w — %s", err, availabilityHint())
	}

	inst := &instance{
		spec:      opts.spec,
		proc:      proc,
		dir:       opts.dir,
		persist:   opts.persist,
		logf:      opts.logf,
		proxy:     proxyEnv{HTTPPort: proxyPort, SOCKSPort: socksPort},
		provision: provision,
		run:       run,
	}

	hostname := filepath.Base(opts.dir)
	cfg := configReq{
		Hostname:  hostname,
		LowerDir:  opts.lower,
		UpperDir:  opts.upper,
		WorkDir:   opts.work,
		MergedDir: opts.merged,
		AppDir:    opts.spec.RepoDir,
		ProxyPort: proxyPort,
		SocksPort: socksPort,
	}
	for _, m := range opts.spec.DataMounts {
		cfg.Mounts = append(cfg.Mounts, mountReq{HostPath: m.HostPath, GuestPath: m.GuestPath})
	}

	// The configuration exchange happens before the dispatcher starts on
	// either side: nothing else can be answered from a sandbox with no root.
	if err := conn.send(frame{ID: 1, Kind: kindRequest, Op: opConfig, Config: &cfg}, nil); err != nil {
		inst.killInit()
		conn.Close()
		return nil, err
	}
	bootCtx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()
	resp, err := recvWithContext(bootCtx, conn)
	if err != nil {
		inst.killInit()
		conn.Close()
		return nil, fmt.Errorf("the sandbox never finished building its root: %w", err)
	}
	if resp.Err != "" {
		inst.killInit()
		conn.Close()
		return nil, errors.New(resp.Err)
	}

	inst.peer = newPeer(conn, inst.handleFromSandbox)
	go inst.peer.serve()
	return inst, nil
}

// recvWithContext bounds a synchronous receive by closing the connection
// when ctx expires — which is also what makes a wedged init recoverable.
func recvWithContext(ctx context.Context, conn *msgConn) (frame, error) {
	type result struct {
		f   frame
		err error
	}
	ch := make(chan result, 1)
	go func() {
		f, files, err := conn.recv()
		for _, file := range files {
			file.Close()
		}
		ch <- result{f, err}
	}()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-ctx.Done():
		return frame{}, ctx.Err()
	}
}

// availabilityHint explains the most common reason a clone into new
// namespaces is refused, for the error that reports it.
func availabilityHint() string {
	if err := (&backend{}).Available(context.Background()); err != nil {
		return err.Error()
	}
	return "the kernel refused to create the sandbox's namespaces"
}

func (i *instance) Exec(ctx context.Context, cmd sandbox.Command) (int, error) {
	// The first run-phase command locks egress down to the approved
	// run-phase allowlist for the rest of the instance's life. Unlike a
	// firewall that has to be applied inside the guest, this takes effect
	// on the next connection: the decision is made out here, per connection,
	// so there is no window in which the old policy is still in force.
	i.latchPhase(cmd.Phase)

	outR, outW, err := os.Pipe()
	if err != nil {
		return -1, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return -1, err
	}

	active := make(chan struct{}, 1)
	stdout := &drainWriter{w: cmd.Stdout, active: active}
	stderr := &drainWriter{w: cmd.Stderr, active: active}
	copies := make(chan struct{}, 2)
	go func() { io.Copy(stdout, outR); copies <- struct{}{} }()
	go func() { io.Copy(stderr, errR); copies <- struct{}{} }()
	defer func() {
		stdout.detach()
		stderr.detach()
		outR.Close()
		errR.Close()
	}()

	req := frame{Op: opExec, Exec: &execReq{
		Script: buildScript(i.spec, cmd),
		Env:    execEnv(i.spec, cmd, i.proxy),
		Dir:    guestAppDir,
	}}
	id, ch, err := i.peer.begin(req, []int{int(outW.Fd()), int(errW.Fd())})
	// The sandbox holds the writing ends now. Ours have to go, or the pipes
	// never reach EOF and the output copies never finish.
	outW.Close()
	errW.Close()
	if err != nil {
		return -1, err
	}

	resp, _, err := i.peer.wait(ctx, id, ch)
	if err != nil {
		if ctx.Err() != nil {
			i.killExec(id)
			return -1, ctx.Err()
		}
		return -1, err
	}
	drainOutput(copies, active)
	return resp.Exit, nil
}

// killExec reaps a cancelled command's process tree inside the sandbox. It
// is best-effort and bounded: the exec is already being abandoned, and a
// sandbox that cannot answer promptly must not hold the caller up as well.
func (i *instance) killExec(id uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), killGrace)
	defer cancel()
	i.peer.call(ctx, frame{Op: opKill, Kill: &killReq{Target: id, Signal: int(syscall.SIGKILL)}}, nil)
}

// latchPhase drops the provisioning hosts on the first run-phase command,
// for good. It is logged because it is the moment the session's reach
// narrows, and an audit trail that records every egress decision should
// record the one that changes what the decisions are.
func (i *instance) latchPhase(phase sandbox.Phase) {
	if phase != sandbox.PhaseRun {
		return
	}
	i.mu.Lock()
	first := !i.runPhase
	i.runPhase = true
	i.mu.Unlock()
	if first {
		i.logf("Network policy locked to the run-phase allowlist (%s).", allowedSummary(i.run))
	}
}

func (i *instance) currentPolicy() egress.Policy {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.runPhase {
		return i.run
	}
	return i.provision
}

// handleFromSandbox answers the one thing the sandbox ever asks for: a
// connection to somewhere outside it.
func (i *instance) handleFromSandbox(ctx context.Context, req frame, files []*os.File) (frame, []int) {
	if req.Op != opDialOut || req.Dial == nil {
		return frame{Err: "unsupported request from the sandbox: " + req.Op}, nil
	}
	return i.dialOut(ctx, req.Dial.Host, req.Dial.Port)
}

// dialOut is where every egress decision in this backend is made.
//
// It runs on the host, out of reach of anything in the sandbox, and it
// answers with a connected socket or with a refusal. The name is checked as
// a name — the thing the approval screen showed a human — rather than
// against addresses resolved earlier, so a host whose DNS rotates keeps
// working and a wildcard pattern means what it says.
func (i *instance) dialOut(ctx context.Context, host string, port int) (frame, []int) {
	policy := i.currentPolicy()
	if port <= 0 || port > 65535 {
		return frame{Err: fmt.Sprintf("invalid port %d", port)}, nil
	}
	if !policy.Allow(host) {
		i.logf("Egress denied: %s:%d is not in this session's allowlist (%s)", host, port, allowedSummary(policy))
		return frame{Err: fmt.Sprintf("%s is not in this session's network allowlist (%s)", host, allowedSummary(policy))}, nil
	}
	dialer := net.Dialer{Timeout: egressDialTimeout, Control: guardEgressAddress}
	dialCtx, cancel := context.WithTimeout(ctx, egressDialTimeout)
	defer cancel()
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return frame{Err: fmt.Sprintf("connecting to %s:%d: %v", host, port, err)}, nil
	}
	defer conn.Close()
	fd, err := detachConn(conn)
	if err != nil {
		return frame{Err: err.Error()}, nil
	}
	return frame{}, []int{fd}
}

func allowedSummary(p egress.Policy) string {
	if p.IsEmpty() {
		return "this session was approved for no network access"
	}
	return "allowed: " + strings.Join(p.Hosts(), ", ")
}

// guardEgressAddress refuses addresses that would turn an approved hostname
// into a way back to the machine RunAnywhere is protecting.
//
// Resolution happens out here, so this is the last check before a connection
// exists — and the one the vz backend has no equivalent of, because there
// the guest resolves for itself. Loopback is the host's own services; the
// link-local range is where cloud instances keep their credential endpoint.
// A name in the allowlist that resolves to either is refused however it was
// spelled.
func guardEgressAddress(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("unparseable egress address %q", address)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("egress address %q did not resolve to an IP", address)
	}
	switch {
	case ip.IsLoopback():
		return fmt.Errorf("refusing egress to %s: that is this machine's own loopback address", ip)
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return fmt.Errorf("refusing egress to %s: link-local addresses (including cloud metadata endpoints) are never reachable from a sandbox", ip)
	case ip.IsUnspecified(), ip.IsMulticast():
		return fmt.Errorf("refusing egress to %s", ip)
	}
	return nil
}

func (i *instance) ForwardPort(ctx context.Context, guestPort int) (string, error) {
	f, addr, err := startForward(context.Background(), i.dialInside, guestPort)
	if err != nil {
		return "", err
	}
	i.mu.Lock()
	i.forwarders = append(i.forwarders, f)
	i.mu.Unlock()
	return addr, nil
}

// dialInside opens a connection to a port inside the sandbox, and is the one
// place that refuses while it is frozen.
//
// A stopped process cannot acknowledge anything, so bytes written to it sit
// there until something gives up. Refusing costs a caller one failed
// connection; tunnelling costs it a connection that hangs for as long as the
// pause lasts, on the address it was told to use.
func (i *instance) dialInside(ctx context.Context, port int) (net.Conn, error) {
	i.mu.Lock()
	frozen := i.frozen
	i.mu.Unlock()
	if frozen {
		return nil, errors.New("sandbox is paused")
	}
	_, files, err := i.peer.call(ctx, frame{Op: opDialIn, Dial: &dialReq{Port: port}}, nil)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("the sandbox passed no connection")
	}
	for _, f := range files[1:] {
		f.Close()
	}
	conn, err := net.FileConn(files[0])
	files[0].Close()
	return conn, err
}

// Pause stops every process in the sandbox. Init is not one of them, so the
// control connection stays up and there is nothing for Resume to rebuild —
// but the forwarding gate still closes first, because a connection that
// slips through in between is one written into a stopped process.
func (i *instance) Pause(ctx context.Context) error {
	i.mu.Lock()
	i.frozen = true
	i.mu.Unlock()
	if _, _, err := i.peer.call(ctx, frame{Op: opFreeze}, nil); err != nil {
		i.mu.Lock()
		i.frozen = false
		i.mu.Unlock()
		return err
	}
	return nil
}

// Resume restarts everything the pause stopped, and is a no-op on a running
// sandbox.
//
// It then checks that the sandbox still answers. Nothing above this seam
// re-creates an instance — a resume is the whole repair — so a resume that
// returned success for a sandbox nothing can reach would leave the session
// reporting itself ready and failing every command.
func (i *instance) Resume(ctx context.Context) error {
	if _, _, err := i.peer.call(ctx, frame{Op: opThaw}, nil); err != nil {
		return fmt.Errorf("resuming the sandbox: %w", err)
	}
	if _, _, err := i.peer.call(ctx, frame{Op: opPing}, nil); err != nil {
		return fmt.Errorf("the sandbox did not answer after resuming: %w", err)
	}
	i.mu.Lock()
	i.frozen = false
	i.mu.Unlock()
	return nil
}

// Close tears the sandbox down. A persistent instance keeps its directory —
// that layer is the environment, and a later Create re-attaches to it.
//
// Init is pid 1 of its own pid namespace, so its exit is the sandbox's:
// every process inside goes with it, and every mount it made is undone by
// the namespace disappearing. There is nothing left on the host to clean up
// but the directory itself.
func (i *instance) Close(ctx context.Context) error {
	var err error
	i.closeOnce.Do(func() {
		i.mu.Lock()
		forwarders := i.forwarders
		i.forwarders = nil
		i.mu.Unlock()
		for _, f := range forwarders {
			f.Close()
		}
		i.peer.close()
		i.waitInit()
		if i.persist {
			return
		}
		err = os.RemoveAll(i.dir)
	})
	return err
}

// waitInit gives init a moment to notice the closed control connection and
// exit, then kills it. Either way the process is reaped, so a long-lived
// daemon does not accumulate zombies.
func (i *instance) waitInit() {
	done := make(chan struct{})
	go func() {
		i.proc.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		i.killInit()
		<-done
	}
}

func (i *instance) killInit() {
	if i.proc != nil {
		i.proc.Kill()
	}
}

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

// drainOutput waits for the output copies to finish after the exit status
// has arrived, giving up once nothing new has arrived for outputDrainGrace.
// The normal case costs nothing: a command whose children have all exited
// leaves both pipes at EOF, so the copies are already done.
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

var unsafeNameChars = regexp.MustCompile(`[^a-zA-Z0-9-]+`)

func instanceName(appName string) string {
	slug := strings.Trim(unsafeNameChars.ReplaceAllString(appName, "-"), "-")
	if slug == "" {
		slug = "app"
	}
	if len(slug) > 40 {
		slug = slug[:40]
	}
	var b [4]byte
	rand.Read(b[:])
	return strings.ToLower(slug) + "-" + hex.EncodeToString(b[:])
}
