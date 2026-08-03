package linuxns

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// The sandbox's only way out.
//
// These listeners run *inside* the sandbox, on loopback, and they hold no
// network of their own: every connection they accept becomes a dialOut call,
// which is answered by the host process only when the approved policy allows
// that hostname. Parsing untrusted proxy traffic therefore happens on the
// inside, where a bug costs nothing that the sandbox did not already have,
// and the decision happens on the outside, where the policy lives.
//
// Two protocols, because between them they cover what the toolchain and
// ordinary tooling speak: HTTP (CONNECT for TLS, absolute-form for plain
// HTTP, which is what apt uses) and SOCKS5 with hostnames (socks5h), which
// covers anything that can be pointed at ALL_PROXY.

// dialOutFunc opens a connection to host:port outside the sandbox, or fails
// because the policy does not allow it.
type dialOutFunc func(ctx context.Context, host string, port int) (net.Conn, error)

// serveProxy accepts connections on ln and serves them with handle until ln
// is closed.
func serveProxy(ctx context.Context, ln net.Listener, handle func(context.Context, net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			handle(ctx, conn)
		}()
	}
}

// serveHTTPProxy handles one client connection speaking to us as an HTTP
// proxy.
//
// CONNECT is the interesting case (every https:// fetch): we ask for the
// socket, say 200, and then the client's TLS goes end to end with the origin
// server — RunAnywhere never sees inside it, and never needs to, because the
// name it checked is the name the client asked to reach.
func serveHTTPProxy(ctx context.Context, client net.Conn, dial dialOutFunc) {
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host, port, err := proxyTarget(req)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, err.Error())
		return
	}

	upstream, err := dial(ctx, host, port)
	if err != nil {
		writeHTTPError(client, http.StatusForbidden, err.Error())
		return
	}
	defer upstream.Close()

	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		pipe(client, upstream)
		return
	}

	// Plain HTTP. Forwarding each request with Request.Write turns the
	// proxy's absolute-form request target back into the origin form a
	// server expects, and keeps the connection reusable for the requests
	// that follow — apt pipelines dozens of them down one connection. A
	// request for a different host ends the loop rather than being sent to
	// the one we were allowed to open.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			stripHopByHop(req)
			if err := req.Write(upstream); err != nil {
				break
			}
			next, err := http.ReadRequest(br)
			if err != nil {
				break
			}
			nextHost, nextPort, err := proxyTarget(next)
			if err != nil || nextHost != host || nextPort != port {
				break
			}
			req = next
		}
		halfCloseWrite(upstream)
	}()
	io.Copy(client, upstream)
	halfCloseWrite(client)
	wg.Wait()
}

// proxyTarget is the host and port a proxied request is asking for.
func proxyTarget(req *http.Request) (string, int, error) {
	if req.Method == http.MethodConnect {
		return splitHostPort(req.Host, 443)
	}
	if req.URL == nil || req.URL.Host == "" {
		return "", 0, fmt.Errorf("this is RunAnywhere's sandbox egress proxy; it only accepts proxy-form requests")
	}
	if req.URL.Scheme != "" && req.URL.Scheme != "http" {
		return "", 0, fmt.Errorf("unsupported proxy scheme %q", req.URL.Scheme)
	}
	return splitHostPort(req.URL.Host, 80)
}

func splitHostPort(authority string, defaultPort int) (string, int, error) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		return strings.Trim(authority, "[]"), defaultPort, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad port in %q", authority)
	}
	return strings.Trim(host, "[]"), port, nil
}

// hopByHop are the headers that belong to this connection rather than to the
// request, and must not be forwarded to the origin server.
var hopByHop = []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHopByHop(req *http.Request) {
	for _, h := range hopByHop {
		req.Header.Del(h)
	}
}

func writeHTTPError(w io.Writer, status int, msg string) {
	body := "runanywhere sandbox egress: " + msg + "\n"
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

// SOCKS5 (RFC 1928), no authentication, CONNECT only. Names are passed
// through as names — the point of socks5h — so the policy check upstream
// sees what the client actually asked for rather than an address it
// resolved somewhere we cannot police.
const (
	socks5Version    = 0x05
	socks5NoAuth     = 0x00
	socks5CmdConnect = 0x01
	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5Succeeded       = 0x00
	socks5GeneralFailure  = 0x01
	socks5NotAllowed      = 0x02
	socks5CmdNotSupported = 0x07
)

func serveSOCKS5(ctx context.Context, client net.Conn, dial dialOutFunc) {
	br := bufio.NewReader(client)
	// Greeting: version, method count, methods.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != socks5Version {
		return
	}
	if _, err := io.ReadFull(br, make([]byte, int(hdr[1]))); err != nil {
		return
	}
	if _, err := client.Write([]byte{socks5Version, socks5NoAuth}); err != nil {
		return
	}

	// Request: version, command, reserved, address type.
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != socks5Version {
		return
	}
	if head[1] != socks5CmdConnect {
		socks5Reply(client, socks5CmdNotSupported)
		return
	}
	var host string
	switch head[3] {
	case socks5AtypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case socks5AtypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case socks5AtypDomain:
		n := make([]byte, 1)
		if _, err := io.ReadFull(br, n); err != nil {
			return
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		socks5Reply(client, socks5GeneralFailure)
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])

	upstream, err := dial(ctx, host, port)
	if err != nil {
		socks5Reply(client, socks5NotAllowed)
		return
	}
	defer upstream.Close()
	if err := socks5Reply(client, socks5Succeeded); err != nil {
		return
	}
	// Anything the client pipelined behind the request belongs upstream.
	if n := br.Buffered(); n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if _, err := upstream.Write(buf); err != nil {
			return
		}
	}
	pipe(client, upstream)
}

// socks5Reply answers with the bound address left as 0.0.0.0:0 — the client
// has no use for it and the sandbox has no address to report.
func socks5Reply(w io.Writer, status byte) error {
	_, err := w.Write([]byte{socks5Version, status, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// pipe copies in both directions until either side is done, half-closing so
// an EOF in one direction reaches the other rather than stranding a peer
// that is still waiting to read.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(b, a)
		halfCloseWrite(b)
	}()
	go func() {
		defer wg.Done()
		io.Copy(a, b)
		halfCloseWrite(a)
	}()
	wg.Wait()
}

// halfCloseWrite shuts down the write side if the connection supports it,
// and otherwise closes outright.
func halfCloseWrite(c net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.(closeWriter); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}
