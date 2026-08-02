//go:build linux || darwin

package linuxns

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The control connection is the only channel between the host and the
// sandbox, and it carries descriptors as well as messages — a command's
// output pipes going in, a connected socket coming back. These tests run
// anywhere a unix socketpair does, which is the point: none of this needs a
// sandbox to be wrong in an interesting way.

func pair(t *testing.T) (*msgConn, *msgConn) {
	t.Helper()
	host, childFile, err := controlPair()
	if err != nil {
		t.Fatal(err)
	}
	child, err := newMsgConn(childFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		host.Close()
		child.Close()
	})
	return host, child
}

func TestFrameCarriesItsDescriptors(t *testing.T) {
	host, child := pair(t)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	sent := frame{ID: 7, Kind: kindRequest, Op: opExec, Exec: &execReq{Script: "echo hi", Env: []string{"A=1"}}}
	if err := host.send(sent, []int{int(w.Fd())}); err != nil {
		t.Fatal(err)
	}
	w.Close() // the receiver has its own copy now

	got, files, err := child.recv()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("received %d descriptors, want 1", len(files))
	}
	if got.ID != sent.ID || got.Op != sent.Op || got.Exec == nil || got.Exec.Script != "echo hi" {
		t.Fatalf("frame did not survive the round trip: %+v", got)
	}
	// The descriptor is a live pipe, not a number: writing to it has to
	// come out of the reader the sender kept.
	if _, err := files[0].WriteString("through the wire"); err != nil {
		t.Fatal(err)
	}
	files[0].Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "through the wire" {
		t.Errorf("read %q through the passed descriptor, want %q", out, "through the wire")
	}
}

// A large frame is written in two pieces (header, then body) and is bigger
// than the socket buffer, so the send only completes as the receiver drains
// it — the same shape as a long shell script or a big environment. The
// descriptors ride the header, so the pairing has to survive both the split
// and the interleaving.
func TestLargeFrameKeepsItsDescriptors(t *testing.T) {
	host, child := pair(t)
	r, w, _ := os.Pipe()
	defer r.Close()

	big := strings.Repeat("x", 2<<20)
	sent := make(chan error, 1)
	go func() {
		sent <- host.send(frame{ID: 1, Kind: kindRequest, Op: opExec, Exec: &execReq{Script: big}}, []int{int(w.Fd())})
	}()
	got, files, err := child.recv()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	w.Close()
	if len(files) != 1 {
		t.Fatalf("received %d descriptors, want 1", len(files))
	}
	defer files[0].Close()
	if got.Exec == nil || len(got.Exec.Script) != len(big) {
		t.Errorf("script came back %d bytes, want %d", len(got.Exec.Script), len(big))
	}
}

// Frames from both sides are in flight at once in the real thing: the host
// asks for a command while the sandbox asks for a connection. The peer must
// keep the two sets of IDs apart.
func TestPeerCallsInBothDirections(t *testing.T) {
	hostConn, childConn := pair(t)

	hostPeer := newPeer(hostConn, func(ctx context.Context, req frame, files []*os.File) (frame, []int) {
		if req.Op != opDialOut {
			return frame{Err: "unexpected op " + req.Op}, nil
		}
		return frame{Exit: req.Dial.Port}, nil
	})
	childPeer := newPeer(childConn, func(ctx context.Context, req frame, files []*os.File) (frame, []int) {
		if req.Op != opExec {
			return frame{Err: "unexpected op " + req.Op}, nil
		}
		return frame{Exit: 42}, nil
	})
	go hostPeer.serve()
	go childPeer.serve()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		resp, _, err := hostPeer.call(ctx, frame{Op: opExec, Exec: &execReq{Script: "true"}}, nil)
		if err != nil {
			t.Errorf("host call: %v", err)
			return
		}
		if resp.Exit != 42 {
			t.Errorf("host got exit %d, want 42", resp.Exit)
		}
	}()
	go func() {
		defer wg.Done()
		resp, _, err := childPeer.call(ctx, frame{Op: opDialOut, Dial: &dialReq{Host: "example.com", Port: 443}}, nil)
		if err != nil {
			t.Errorf("sandbox call: %v", err)
			return
		}
		if resp.Exit != 443 {
			t.Errorf("sandbox got %d, want 443", resp.Exit)
		}
	}()
	wg.Wait()
}

// An error from the far side arrives as an error, not as a zero value that
// reads like success.
func TestPeerCallSurfacesRemoteError(t *testing.T) {
	hostConn, childConn := pair(t)
	hostPeer := newPeer(hostConn, nil)
	childPeer := newPeer(childConn, func(ctx context.Context, req frame, files []*os.File) (frame, []int) {
		return frame{Err: "google.com is not in this session's network allowlist"}, nil
	})
	go hostPeer.serve()
	go childPeer.serve()

	_, _, err := hostPeer.call(context.Background(), frame{Op: opExec}, nil)
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("call error = %v, want the remote message", err)
	}
}

// If the sandbox dies, everything waiting on it has to be told. A caller
// blocked forever on a peer that has gone away is how a session wedges.
func TestPeerReleasesWaitersWhenTheConnectionDies(t *testing.T) {
	hostConn, childConn := pair(t)
	hostPeer := newPeer(hostConn, nil)
	go hostPeer.serve()

	done := make(chan error, 1)
	go func() {
		_, _, err := hostPeer.call(context.Background(), frame{Op: opExec}, nil)
		done <- err
	}()
	// Nothing answers; the far end simply goes away.
	time.Sleep(50 * time.Millisecond)
	childConn.Close()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a call outliving its connection returned success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a call outlived its connection without ever returning")
	}
}

func TestPeerCallRespectsContext(t *testing.T) {
	hostConn, childConn := pair(t)
	hostPeer := newPeer(hostConn, nil)
	childPeer := newPeer(childConn, func(ctx context.Context, req frame, files []*os.File) (frame, []int) {
		<-ctx.Done() // never answers
		return frame{}, nil
	})
	go hostPeer.serve()
	go childPeer.serve()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, err := hostPeer.call(ctx, frame{Op: opExec}, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("call error = %v, want a deadline", err)
	}
}
