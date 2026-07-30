package vz

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The exec path is tested against a real SSH server rather than a mock,
// because the bug it fixes lives in the protocol: a command's exit status and
// the end of its output stream are two different events, and the second one
// belongs to whoever is holding the channel's pipes — which for a detached
// process is nobody we control.

// fakeSSHD is an SSH server that runs no commands. Each exec request gets a
// scripted reply, so a test can reproduce exactly the guest behaviour it
// cares about: output, an exit status, and — the interesting case — a channel
// that stays open afterwards because something inherited its pipes.
type fakeSSHD struct {
	ln     net.Listener
	signer ssh.Signer

	// hold keeps the channel open after the exit status, standing in for a
	// backgrounded process still holding stdout/stderr.
	hold bool
	// stdout is written before the exit status is sent.
	stdout string
	// exitStatus is what the server reports for every command.
	exitStatus uint32
	// lateOutput, when set, is written after the exit status, standing in
	// for output still in flight when the command ends.
	lateOutput string
	// neverEnds matches commands the server should leave running: no
	// output, no exit status, ever — a command still in progress.
	neverEnds string

	mu    sync.Mutex
	execs []string
	// held channels are closed on shutdown so the server's goroutines exit.
	stop chan struct{}
}

func newFakeSSHD(t *testing.T) *fakeSSHD {
	t.Helper()
	_, _, priv, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSSHD{ln: ln, signer: signer, exitStatus: 0, stop: make(chan struct{})}
	go s.serve()
	t.Cleanup(func() {
		close(s.stop)
		ln.Close()
	})
	return s
}

func (s *fakeSSHD) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execs...)
}

func (s *fakeSSHD) serve() {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(s.signer)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn, cfg)
	}
}

func (s *fakeSSHD) handleConn(conn net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "only sessions here")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			return
		}
		go s.handleSession(ch, chReqs)
	}
}

func (s *fakeSSHD) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				req.Reply(false, nil)
			}
			continue
		}
		var msg execRequest
		ssh.Unmarshal(req.Payload, &msg)
		s.mu.Lock()
		s.execs = append(s.execs, msg.Command)
		s.mu.Unlock()
		req.Reply(true, nil)

		if s.neverEnds != "" && strings.Contains(msg.Command, s.neverEnds) {
			<-s.stop
			return
		}
		if s.stdout != "" {
			ch.Write([]byte(s.stdout))
		}
		var status [4]byte
		binary.BigEndian.PutUint32(status[:], s.exitStatus)
		ch.SendRequest("exit-status", false, status[:])
		if s.lateOutput != "" {
			ch.Write([]byte(s.lateOutput))
		}
		if s.hold {
			// The detached-process case: the command is over and reported,
			// but its pipes are still held, so the channel never closes.
			<-s.stop
			return
		}
		ch.Close()
		return
	}
}

func (s *fakeSSHD) dial(t *testing.T) *ssh.Client {
	t.Helper()
	_, _, priv, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	client, err := dialSSHOnce(s.ln.Addr().String(), signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestRunGuestReturnsOnExitStatus(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.stdout = "hello\n"
	client := srv.dial(t)

	var out bytes.Buffer
	code, err := runScript(context.Background(), client, "echo hello", &out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if out.String() != "hello\n" {
		t.Errorf("stdout = %q, want %q", out.String(), "hello\n")
	}
}

// The regression test for fault A: a process that inherited the channel's
// pipes must not get to decide when the command finished. Before the fix this
// call never returned, and the session daemon held its exec queue behind it
// for as long as the detached process lived.
func TestRunGuestReturnsWhileSomethingHoldsTheChannel(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.stdout = "server started\n"
	srv.hold = true
	client := srv.dial(t)

	done := make(chan int, 1)
	go func() {
		var out bytes.Buffer
		code, err := runScript(context.Background(), client, "nohup server &", &out, nil)
		if err != nil {
			t.Errorf("exec returned an error: %v", err)
		}
		if !strings.Contains(out.String(), "server started") {
			t.Errorf("output lost: %q", out.String())
		}
		done <- code
	}()

	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("exec never returned while a detached process held the channel")
	}
}

// Output already in flight when the status arrives still reaches the caller;
// the drain is what buys it that window.
func TestRunGuestDrainsLateOutput(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.lateOutput = "trailing line\n"
	srv.hold = true
	client := srv.dial(t)

	var out bytes.Buffer
	code, err := runScript(context.Background(), client, "chatty", &out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "trailing line") {
		t.Errorf("late output was dropped: %q", out.String())
	}
}

func TestRunGuestReportsExitStatus(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.exitStatus = 3
	client := srv.dial(t)

	code, err := runScript(context.Background(), client, "false", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 {
		t.Errorf("exit = %d, want 3", code)
	}
}

// A cancelled exec kills the process tree it started, not just the shell on
// top of it: the reap runs as its own command against the session leader the
// payload recorded.
func TestCancelledExecReapsItsSession(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.neverEnds = "sleep 600" // the exec is still running when it is cancelled
	client := srv.dial(t)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	script := guestScript{Text: "sleep 600", PIDFile: guestExecDir + "/deadbeef.pid"}
	if _, err := runGuest(ctx, client, script, nil, nil); err == nil {
		t.Fatal("a cancelled exec should return ctx.Err()")
	}

	var reaped bool
	for _, cmd := range srv.commands() {
		if strings.Contains(cmd, script.PIDFile) && strings.Contains(cmd, "kill -KILL") {
			reaped = true
		}
	}
	if !reaped {
		t.Errorf("no reap command ran for the cancelled exec; commands were %q", srv.commands())
	}
}

// Nothing may write to the caller's writers after the exec has returned: the
// session daemon has already framed a done frame onto them.
func TestRunGuestStopsWritingAfterItReturns(t *testing.T) {
	srv := newFakeSSHD(t)
	srv.hold = true
	client := srv.dial(t)

	w := &recordingWriter{}
	if _, err := runScript(context.Background(), client, "detach", w, w); err != nil {
		t.Fatal(err)
	}
	w.seal()
	// Whatever the held channel does now must not reach the caller.
	time.Sleep(100 * time.Millisecond)
	if w.wroteAfterSeal() {
		t.Error("output arrived after the exec returned")
	}
}

type recordingWriter struct {
	mu     sync.Mutex
	sealed bool
	late   bool
}

func (r *recordingWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed {
		r.late = true
	}
	return len(p), nil
}

func (r *recordingWriter) seal() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed = true
}

func (r *recordingWriter) wroteAfterSeal() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.late
}
