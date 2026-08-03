package linuxns

import (
	"context"
	"fmt"
	"net"
)

// forwarder exposes a port inside the sandbox on the host's loopback.
//
// Every accepted connection asks for a fresh socket into the sandbox rather
// than holding one, because the answer can change: while the sandbox is
// frozen there is nothing safe to write into, and the dial refuses. The
// listener stays open across a pause either way, so the address a caller was
// handed survives instead of being surrendered to whatever grabs the port
// next — and a caller that connects meanwhile is refused promptly instead of
// being tunnelled into a stopped process that will never answer.
type forwarder struct {
	ln   net.Listener
	dial func(context.Context, int) (net.Conn, error)
	port int
}

// startForward listens on 127.0.0.1, preferring the same port number as the
// sandbox uses and falling back to an ephemeral one.
func startForward(ctx context.Context, dial func(context.Context, int) (net.Conn, error), guestPort int) (*forwarder, string, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
	if err != nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, "", err
		}
	}
	f := &forwarder{ln: ln, dial: dial, port: guestPort}
	go f.serve(ctx)
	return f, ln.Addr().String(), nil
}

func (f *forwarder) serve(ctx context.Context) {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return // listener closed
		}
		go func() {
			defer conn.Close()
			inside, err := f.dial(ctx, f.port)
			if err != nil {
				return // frozen, or nothing listening: refuse, don't tunnel
			}
			defer inside.Close()
			pipe(conn, inside)
		}()
	}
}

func (f *forwarder) Close() error { return f.ln.Close() }
