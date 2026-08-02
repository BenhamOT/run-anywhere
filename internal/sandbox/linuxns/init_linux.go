//go:build linux

package linuxns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// controlFD is the descriptor the control socketpair is inherited on.
	controlFD = 3
	// dialInsideTimeout bounds a connection to a port inside the sandbox.
	// Both ends are on the same loopback, so anything listening answers at
	// once and anything slower is not listening.
	dialInsideTimeout = 5 * time.Second
	// reapPollInterval is how often the reaper checks for exited children
	// without having been woken by SIGCHLD.
	reapPollInterval = time.Second
)

// The sandbox's init: pid 1 inside, and the only process there that
// RunAnywhere wrote.
//
// It is deliberately small. It builds the root, brings up loopback, serves
// the egress proxies, and then does three things on request: run a command,
// open a connection, and stop or start everything. It holds no policy — the
// host process decides what may be reached, and init only ever receives an
// already-connected socket. Being pid 1 of its own namespace is also what
// makes teardown total: when this process goes, the kernel takes every
// process in the sandbox with it.

// RunInit is the entry point of the re-exec'd child. It never returns
// normally: when the control connection closes, the sandbox is over.
func RunInit() error {
	conn, err := newMsgConn(os.NewFile(controlFD, "control"))
	if err != nil {
		return fmt.Errorf("sandbox init: adopting the control socket: %w", err)
	}

	// The first frame is the layout to build. It is handled before the
	// dispatcher starts, because nothing else can be answered from a
	// sandbox that has no root yet.
	req, files, err := conn.recv()
	if err != nil {
		return fmt.Errorf("sandbox init: reading its configuration: %w", err)
	}
	for _, f := range files {
		f.Close()
	}
	if req.Op != opConfig || req.Config == nil {
		return fmt.Errorf("sandbox init: expected %q first, got %q", opConfig, req.Op)
	}
	s := &sandboxInit{execs: map[uint64]int{}, waiters: map[int]chan int{}}
	setupErr := s.setup(*req.Config)
	resp := frame{ID: req.ID, Kind: kindResponse, Op: opConfig}
	if setupErr != nil {
		resp.Err = setupErr.Error()
	}
	if err := conn.send(resp, nil); err != nil {
		return err
	}
	if setupErr != nil {
		return setupErr
	}

	s.peer = newPeer(conn, s.handle)
	go s.reap()
	s.startProxies(*req.Config)
	s.peer.serve()
	return nil
}

type sandboxInit struct {
	peer *peer

	mu sync.Mutex
	// execs maps a request ID to the pid of the session it leads, so a kill
	// has something to aim at.
	execs map[uint64]int
	// waiters maps a pid to the channel its exit status is delivered on.
	waiters map[int]chan int
	// frozen is set between a freeze and a thaw. New commands are refused
	// while it holds: a process started then would be the one thing in a
	// stopped sandbox still running.
	frozen bool
}

func (s *sandboxInit) setup(cfg configReq) error {
	if cfg.Hostname != "" {
		unix.Sethostname([]byte(cfg.Hostname))
	}
	if err := setupRoot(cfg); err != nil {
		return err
	}
	writeGuestFiles(cfg.Hostname)
	if err := bringUpLoopback(); err != nil {
		return fmt.Errorf("bringing up the sandbox's loopback interface: %w", err)
	}
	return nil
}

// startProxies serves the egress proxies on loopback inside the sandbox.
//
// They are started even when the session allows no egress at all: a policy
// that permits nothing still answers, and a refusal that says which host was
// denied is worth far more to whoever reads the error than a connection that
// fails with no explanation.
func (s *sandboxInit) startProxies(cfg configReq) {
	listen := func(port int, serve func(context.Context, net.Conn, dialOutFunc)) {
		if port <= 0 {
			return
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "runanywhere: sandbox egress proxy could not listen on port %d: %v\n", port, err)
			return
		}
		go serveProxy(context.Background(), ln, func(ctx context.Context, c net.Conn) {
			serve(ctx, c, s.dialOut)
		})
	}
	listen(cfg.ProxyPort, serveHTTPProxy)
	listen(cfg.SocksPort, serveSOCKS5)
}

// dialOut asks the host for a connection. The host answers with a socket or
// with the reason it will not, and that reason is the one an agent reads out
// of curl's output — so it is worth being a sentence rather than a code.
func (s *sandboxInit) dialOut(ctx context.Context, host string, port int) (net.Conn, error) {
	resp, files, err := s.peer.call(ctx, frame{Op: opDialOut, Dial: &dialReq{Host: host, Port: port}}, nil)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("the host allowed %s:%d but passed no connection", host, port)
	}
	defer func() {
		for _, f := range files[1:] {
			f.Close()
		}
	}()
	conn, err := net.FileConn(files[0])
	files[0].Close()
	if err != nil {
		return nil, err
	}
	_ = resp
	return conn, nil
}

func (s *sandboxInit) handle(ctx context.Context, req frame, files []*os.File) (frame, []int) {
	switch req.Op {
	case opExec:
		return s.handleExec(req, files)
	case opKill:
		return s.handleKill(req)
	case opDialIn:
		return s.handleDialIn(req)
	case opFreeze:
		return s.setFrozen(true)
	case opThaw:
		return s.setFrozen(false)
	case opPing:
		return frame{}, nil
	default:
		return frame{Err: "unknown sandbox op " + req.Op}, nil
	}
}

// handleExec runs one command and answers when it exits.
//
// The answer is the *process's* exit status, taken from wait(2). Nothing
// about the command's output can delay or withhold it: a server the command
// leaves running inherits the pipes it was given, and on a backend that let
// those pipes decide when a command had finished, one backgrounded process
// could wedge the session's exec queue for as long as it lived.
//
// Each command leads its own session (Setsid), which is what gives a
// cancelled exec a whole tree to kill rather than just the shell on top.
func (s *sandboxInit) handleExec(req frame, files []*os.File) (frame, []int) {
	if req.Exec == nil {
		return frame{Err: "exec request carried no command"}, nil
	}
	if len(files) < 2 {
		return frame{Err: "exec request carried no output descriptors"}, nil
	}
	s.mu.Lock()
	frozen := s.frozen
	s.mu.Unlock()
	if frozen {
		return frame{Err: "the sandbox is paused"}, nil
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return frame{Err: "opening /dev/null in the sandbox: " + err.Error()}, nil
	}
	defer devNull.Close()

	dir := req.Exec.Dir
	if dir == "" {
		dir = guestAppDir
	}
	if _, err := os.Stat(dir); err != nil {
		dir = "/"
	}
	pid, err := syscall.ForkExec("/bin/sh", []string{"sh", "-c", req.Exec.Script}, &syscall.ProcAttr{
		Dir:   dir,
		Env:   req.Exec.Env,
		Files: []uintptr{devNull.Fd(), files[0].Fd(), files[1].Fd()},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return frame{Err: "starting the command: " + err.Error()}, nil
	}
	// The command owns the output pipes now. Init's copies go immediately,
	// so the pipes reach EOF the moment the last writer *in the sandbox*
	// lets go — which is what lets the host tell "the command's output is
	// finished" from "something it left running still holds the pipes",
	// rather than always waiting out the drain grace.
	files[0].Close()
	files[1].Close()

	done := s.expect(pid)
	s.mu.Lock()
	s.execs[req.ID] = pid
	s.mu.Unlock()

	code := <-done

	s.mu.Lock()
	delete(s.execs, req.ID)
	s.mu.Unlock()
	return frame{Exit: code}, nil
}

func (s *sandboxInit) handleKill(req frame) (frame, []int) {
	if req.Kill == nil {
		return frame{Err: "kill request named no target"}, nil
	}
	s.mu.Lock()
	pid, ok := s.execs[req.Kill.Target]
	s.mu.Unlock()
	if !ok {
		return frame{}, nil // already finished; nothing to kill
	}
	sig := syscall.Signal(req.Kill.Signal)
	if sig == 0 {
		sig = syscall.SIGKILL
	}
	killSession(pid, sig)
	return frame{}, nil
}

// handleDialIn opens a connection to a port inside the sandbox and hands the
// socket out. It is how a forwarded port reaches a server in here: the host
// never gets an address into this network namespace, only a connected
// socket, and only for a port the session asked to forward.
func (s *sandboxInit) handleDialIn(req frame) (frame, []int) {
	if req.Dial == nil || req.Dial.Port <= 0 {
		return frame{Err: "dial request named no port"}, nil
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", req.Dial.Port), dialInsideTimeout)
	if err != nil {
		return frame{Err: err.Error()}, nil
	}
	defer conn.Close()
	fd, err := detachConn(conn)
	if err != nil {
		return frame{Err: err.Error()}, nil
	}
	return frame{}, []int{fd}
}

// setFrozen stops or restarts every process in the sandbox.
//
// kill(-1) from pid 1 of a pid namespace reaches everything in that
// namespace and nothing outside it, and spares init itself — which is the
// point: the control connection stays answerable through a pause, so there
// is nothing for a resume to rebuild.
func (s *sandboxInit) setFrozen(freeze bool) (frame, []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := syscall.SIGCONT
	if freeze {
		sig = syscall.SIGSTOP
	}
	if err := unix.Kill(-1, sig); err != nil && !errors.Is(err, unix.ESRCH) {
		return frame{Err: err.Error()}, nil
	}
	s.frozen = freeze
	return frame{}, nil
}

// expect registers interest in a pid's exit status before the reaper can
// see it.
func (s *sandboxInit) expect(pid int) <-chan int {
	ch := make(chan int, 1)
	s.mu.Lock()
	s.waiters[pid] = ch
	s.mu.Unlock()
	return ch
}

// reap is the sandbox's only caller of wait(2).
//
// Being pid 1 means every orphan in the namespace reparents here, so this
// loop is what keeps a sandbox that runs for weeks from filling with
// zombies. It is also why nothing else may wait: a second waiter would race
// this one for a command's exit status, and whichever lost would report a
// command as having vanished.
func (s *sandboxInit) reap() {
	sigchld := make(chan os.Signal, 1)
	signal.Notify(sigchld, unix.SIGCHLD)
	for {
		for {
			var status unix.WaitStatus
			pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || pid <= 0 {
				break // nothing left that has exited
			}
			s.mu.Lock()
			ch, ok := s.waiters[pid]
			delete(s.waiters, pid)
			s.mu.Unlock()
			if ok {
				ch <- exitCode(status)
			}
		}
		// The timeout is a safety net, not the mechanism: signals can be
		// coalesced, and a missed one must not leave a finished command
		// waiting forever for its own exit status.
		select {
		case <-sigchld:
		case <-time.After(reapPollInterval):
		}
	}
}

// exitCode turns a wait status into the shell convention: the process's own
// status, or 128+n when a signal ended it.
func exitCode(status unix.WaitStatus) int {
	if status.Signaled() {
		return 128 + int(status.Signal())
	}
	return status.ExitStatus()
}

// killSession kills a command's whole process tree.
//
// The command leads its own session, so its process group covers what it
// started; anything that broke away with a setsid of its own is found by
// walking /proc for the session id. That check is also what makes a recycled
// pid harmless — a process that is not in the session we started is not ours
// to kill.
func killSession(sid int, sig syscall.Signal) {
	unix.Kill(-sid, sig)
	unix.Kill(sid, sig)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == sid || pid == 1 {
			continue
		}
		if sessionOf(pid) == sid {
			unix.Kill(pid, sig)
		}
	}
}

// sessionOf reads a process's session id out of /proc/<pid>/stat. The comm
// field can contain anything including spaces and brackets, so the fields
// are counted from the last ")" rather than from the start.
func sessionOf(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return -1
	}
	i := strings.LastIndex(string(data), ")")
	if i < 0 {
		return -1
	}
	fields := strings.Fields(string(data)[i+1:])
	// After comm: state, ppid, pgrp, session — session is the fourth.
	if len(fields) < 4 {
		return -1
	}
	sid, err := strconv.Atoi(fields[3])
	if err != nil {
		return -1
	}
	return sid
}

// detachConn takes a connection's descriptor away from the Go runtime so it
// can be passed to another process. The connection is left to the caller to
// close; the returned descriptor is independent of it.
func detachConn(conn net.Conn) (int, error) {
	type filer interface{ File() (*os.File, error) }
	f, ok := conn.(filer)
	if !ok {
		return -1, fmt.Errorf("connection of type %T cannot be passed on", conn)
	}
	file, err := f.File()
	if err != nil {
		return -1, err
	}
	defer file.Close()
	fd, err := unix.Dup(int(file.Fd()))
	if err != nil {
		return -1, err
	}
	return fd, nil
}
