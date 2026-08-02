//go:build linux || darwin

package linuxns

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
)

// maxFrameBytes bounds one control frame. Frames carry shell scripts and
// environments, never bulk data, so this is generous; the cap exists so a
// corrupt or hostile length prefix cannot make either side allocate the
// machine's memory.
const maxFrameBytes = 8 << 20

// maxFrameFDs bounds how many descriptors may ride with one frame. Two
// (stdout and stderr) is the most any op sends.
const maxFrameFDs = 4

// msgConn is one end of the control socketpair: length-prefixed JSON frames
// with file descriptors attached.
//
// The header goes out in its own sendmsg with the descriptors on it, and the
// body follows as ordinary bytes. That is what makes the pairing
// deterministic on a stream socket: ancillary data is delivered with the
// read that consumes the first byte it was sent with, so a receiver that
// reads exactly the four header bytes first always gets that frame's
// descriptors and never the next frame's.
type msgConn struct {
	uc *net.UnixConn

	wmu sync.Mutex
	rmu sync.Mutex
}

// controlPair returns the two ends of a connected socketpair: the caller's
// end as a msgConn, and the other end as a file to hand to a child process.
func controlPair() (*msgConn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("creating the sandbox control socket: %w", err)
	}
	local := os.NewFile(uintptr(fds[0]), "control-host")
	remote := os.NewFile(uintptr(fds[1]), "control-child")
	conn, err := newMsgConn(local)
	if err != nil {
		local.Close()
		remote.Close()
		return nil, nil, err
	}
	return conn, remote, nil
}

// newMsgConn adopts f as a control connection. f is closed on return
// (net.FileConn keeps its own duplicate).
func newMsgConn(f *os.File) (*msgConn, error) {
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("control connection is %T, not a unix socket", c)
	}
	return &msgConn{uc: uc}, nil
}

// send writes one frame, passing fds with it. The descriptors stay the
// caller's to close.
func (c *msgConn) send(f frame, fds []int) error {
	body, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(body) > maxFrameBytes {
		return fmt.Errorf("control frame is %d bytes, over the %d limit", len(body), maxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))

	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, _, err := c.uc.WriteMsgUnix(hdr[:], oob, nil); err != nil {
		return err
	}
	_, err = c.uc.Write(body)
	return err
}

// recv reads the next frame and any descriptors sent with it. The returned
// files belong to the caller.
func (c *msgConn) recv() (frame, []*os.File, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	var hdr [4]byte
	oob := make([]byte, syscall.CmsgSpace(4*maxFrameFDs))
	n, oobn, _, _, err := c.uc.ReadMsgUnix(hdr[:], oob)
	if err != nil {
		return frame{}, nil, err
	}
	files, ferr := filesFromOOB(oob[:oobn])
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	if ferr != nil {
		closeAll()
		return frame{}, nil, ferr
	}
	// A short header read is possible in principle on a stream socket; the
	// rest arrives as ordinary bytes, and any descriptors already came with
	// the first byte above.
	if n < len(hdr) {
		if _, err := io.ReadFull(c.uc, hdr[n:]); err != nil {
			closeAll()
			return frame{}, nil, err
		}
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size > maxFrameBytes {
		closeAll()
		return frame{}, nil, fmt.Errorf("control frame claims %d bytes, over the %d limit", size, maxFrameBytes)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(c.uc, body); err != nil {
		closeAll()
		return frame{}, nil, err
	}
	var f frame
	if err := json.Unmarshal(body, &f); err != nil {
		closeAll()
		return frame{}, nil, fmt.Errorf("malformed control frame: %w", err)
	}
	return f, files, nil
}

func (c *msgConn) Close() error { return c.uc.Close() }

func filesFromOOB(oob []byte) ([]*os.File, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("reading passed descriptors: %w", err)
	}
	var files []*os.File
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			continue // not a descriptor message
		}
		for _, fd := range fds {
			syscall.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "passed-fd"))
		}
	}
	return files, nil
}

// reply is one answer to a call: the frame plus whatever descriptors came
// with it.
type reply struct {
	f     frame
	files []*os.File
}

// handlerFunc answers a request that arrived from the other side. It returns
// the response frame and any descriptors to send with it; those descriptors
// are closed by the peer once written.
type handlerFunc func(ctx context.Context, req frame, files []*os.File) (frame, []int)

// peer multiplexes the control connection: it matches responses to the calls
// that are waiting for them, and dispatches inbound requests to a handler.
//
// Both ends of the connection run one. IDs are per-direction, so a response
// is unambiguous — it always travels opposite to the request it answers.
type peer struct {
	conn     *msgConn
	handle   handlerFunc
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	nextID   uint64
	pending  map[uint64]chan reply
	done     chan struct{}
	closeErr error
}

func newPeer(conn *msgConn, handle handlerFunc) *peer {
	ctx, cancel := context.WithCancel(context.Background())
	return &peer{
		conn:    conn,
		handle:  handle,
		ctx:     ctx,
		cancel:  cancel,
		pending: make(map[uint64]chan reply),
		done:    make(chan struct{}),
	}
}

// serve runs the read loop until the connection fails or is closed.
func (p *peer) serve() {
	defer close(p.done)
	for {
		f, files, err := p.conn.recv()
		if err != nil {
			p.fail(err)
			return
		}
		switch f.Kind {
		case kindResponse:
			p.deliver(f, files)
		case kindRequest:
			go p.dispatch(f, files)
		default:
			for _, file := range files {
				file.Close()
			}
		}
	}
}

func (p *peer) dispatch(req frame, files []*os.File) {
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	if p.handle == nil {
		p.conn.send(frame{ID: req.ID, Kind: kindResponse, Op: req.Op, Err: "no handler for " + req.Op}, nil)
		return
	}
	resp, fds := p.handle(p.ctx, req, files)
	resp.ID = req.ID
	resp.Kind = kindResponse
	resp.Op = req.Op
	err := p.conn.send(resp, fds)
	for _, fd := range fds {
		syscall.Close(fd)
	}
	if err != nil {
		p.fail(err)
	}
}

func (p *peer) deliver(f frame, files []*os.File) {
	p.mu.Lock()
	ch, ok := p.pending[f.ID]
	delete(p.pending, f.ID)
	p.mu.Unlock()
	if !ok {
		for _, file := range files {
			file.Close()
		}
		return
	}
	ch <- reply{f: f, files: files}
}

// fail records why the connection ended and releases everything waiting on
// it. A caller blocked in call gets an error rather than hanging forever on
// a peer that has gone away.
func (p *peer) fail(err error) {
	p.mu.Lock()
	if p.closeErr == nil {
		p.closeErr = err
	}
	waiters := p.pending
	p.pending = make(map[uint64]chan reply)
	p.mu.Unlock()
	p.cancel()
	for id, ch := range waiters {
		ch <- reply{f: frame{ID: id, Kind: kindResponse, Err: err.Error()}}
	}
}

var errPeerClosed = errors.New("the sandbox control connection is closed")

// call sends a request and waits for its response.
//
// ctx bounds the wait, not the request: a cancelled call stops waiting but
// the other side is still working, so callers that need the work stopped
// (an exec) send an explicit kill rather than relying on this.
func (p *peer) call(ctx context.Context, f frame, fds []int) (frame, []*os.File, error) {
	id, ch, err := p.begin(f, fds)
	if err != nil {
		return frame{}, nil, err
	}
	return p.wait(ctx, id, ch)
}

// begin sends a request and returns the channel its response will arrive on.
//
// It is split from the waiting half because a caller sometimes has work to do
// between the two: an exec passes the pipe ends it wants the other side to
// write to, and must close its own copies before waiting, or the output it is
// waiting to read never reaches EOF.
func (p *peer) begin(f frame, fds []int) (uint64, <-chan reply, error) {
	ch := make(chan reply, 1)
	p.mu.Lock()
	if p.closeErr != nil {
		err := p.closeErr
		p.mu.Unlock()
		return 0, nil, err
	}
	p.nextID++
	id := p.nextID
	p.pending[id] = ch
	p.mu.Unlock()

	f.ID = id
	f.Kind = kindRequest
	if err := p.conn.send(f, fds); err != nil {
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
		return 0, nil, err
	}
	return id, ch, nil
}

// wait blocks for the response to a request begun with begin.
func (p *peer) wait(ctx context.Context, id uint64, ch <-chan reply) (frame, []*os.File, error) {
	select {
	case r := <-ch:
		if r.f.Err != "" {
			for _, file := range r.files {
				file.Close()
			}
			return r.f, nil, errors.New(r.f.Err)
		}
		return r.f, r.files, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
		return frame{}, nil, ctx.Err()
	case <-p.done:
		p.mu.Lock()
		err := p.closeErr
		p.mu.Unlock()
		if err == nil {
			err = errPeerClosed
		}
		return frame{}, nil, err
	}
}

func (p *peer) close() {
	p.conn.Close()
	p.cancel()
}
