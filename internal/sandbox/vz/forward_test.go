package vz

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// These tests run against a real SSH connection rather than the fake
// backend, because what they are about is the connection: a forwarded port
// is the one part of a paused sandbox still reachable from outside, and
// both bugs they cover are invisible to anything that does not actually
// speak SSH.

// echoServer is a TCP server that greets each connection with tag and hangs
// up — the stand-in for whatever is listening inside the guest. The tag is
// how a test tells which guest a forward actually reached.
func echoServer(t *testing.T, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.WriteString(conn, tag)
			}()
		}
	}()
	return ln.Addr().String()
}

// sshTestServer serves direct-tcpip channels, which is the only thing a
// forwarder ever asks its connection for. It counts channel opens so a test
// can assert that no bytes reached the guest at all — the distinction that
// matters when the guest is supposed to be frozen.
type sshTestServer struct {
	addr string

	mu    sync.Mutex
	opens int
}

func (s *sshTestServer) channelOpens() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opens
}

func newSSHTestServer(t *testing.T, upstream string) *sshTestServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostKey)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &sshTestServer{addr: ln.Addr().String()}

	go func() {
		for {
			nConn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(nConn, cfg, upstream)
		}
	}()
	return s
}

func (s *sshTestServer) handle(nConn net.Conn, cfg *ssh.ServerConfig, upstream string) {
	_, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		nConn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "direct-tcpip" {
			newCh.Reject(ssh.UnknownChannelType, "only direct-tcpip here")
			continue
		}
		s.mu.Lock()
		s.opens++
		s.mu.Unlock()
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			defer ch.Close()
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				return
			}
			defer up.Close()
			go io.Copy(up, ch)
			io.Copy(ch, up)
		}()
	}
}

func (s *sshTestServer) dial(t *testing.T) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// readForward connects to the forward's host address and returns whatever
// came back, which is the tag of the guest it was tunnelled to.
func readForward(t *testing.T, addr string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dialling the forwarded port: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading from the forwarded port: %v", err)
	}
	return string(b)
}

// A forward outlives the connection it was created with: a pause can kill
// that connection, and Resume replaces it. A forwarder that captured the
// client instead of asking for the current one keeps tunnelling into the
// dead one for the life of the box, with its host listener still open —
// which is what made a resumed session look like a broken server.
func TestForwardUsesTheCurrentConnection(t *testing.T) {
	before := newSSHTestServer(t, echoServer(t, "before"))
	after := newSSHTestServer(t, echoServer(t, "after"))

	var mu sync.Mutex
	current := before.dial(t)

	f, addr, err := startForward(func() (*ssh.Client, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if got := readForward(t, addr); got != "before" {
		t.Fatalf("forward reached %q, want %q", got, "before")
	}

	// What a resume does: the connection is replaced wholesale.
	replacement := after.dial(t)
	mu.Lock()
	current = replacement
	mu.Unlock()

	if got := readForward(t, addr); got != "after" {
		t.Errorf("forward reached %q after the connection was replaced, want %q — it is still using the connection it started with", got, "after")
	}
}

// While the guest is paused there is nothing safe to tunnel into: bytes
// written to a frozen guest go unacknowledged until the host TCP stack
// abandons the connection, which takes down execs, process probes and every
// other forward with it, permanently. So a connection arriving during a
// pause must be refused without reaching the guest — and the listener must
// stay open, or the host address the caller was given is surrendered to
// whatever grabs the port next.
func TestForwardRefusesWhilePausedWithoutTouchingTheGuest(t *testing.T) {
	srv := newSSHTestServer(t, echoServer(t, "guest"))
	client := srv.dial(t)

	var paused atomic.Bool
	paused.Store(true)

	f, addr, err := startForward(func() (*ssh.Client, error) {
		if paused.Load() {
			return nil, errors.New("sandbox is paused")
		}
		return client, nil
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// The listener still accepts — the address has to survive the pause —
	// and then closes the connection without tunnelling it.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("the forwarded port stopped accepting during a pause: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(conn)
	conn.Close()
	if err != nil {
		t.Fatalf("reading from a paused forward: %v", err)
	}
	if len(b) != 0 {
		t.Errorf("a paused forward returned %q, want nothing", b)
	}
	if n := srv.channelOpens(); n != 0 {
		t.Fatalf("a connection during a pause opened %d channel(s) on the guest connection, want 0 — this is what kills the connection for good", n)
	}

	// And the same forward works again once the guest is back, on the same
	// address: nothing was torn down, only gated.
	paused.Store(false)
	if got := readForward(t, addr); got != "guest" {
		t.Errorf("forward reached %q after resume, want %q", got, "guest")
	}
	if n := srv.channelOpens(); n != 1 {
		t.Errorf("channel opens after resume = %d, want 1", n)
	}
}
