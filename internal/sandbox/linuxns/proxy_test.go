package linuxns

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The proxies are the sandbox's only route out, so what they do with a
// refusal matters as much as what they do with a grant: a denied connection
// has to fail, and it has to fail with something an agent can read.

// fakeOutside stands in for the host side of dial-out: it allows one
// hostname and records what it was asked for.
type fakeOutside struct {
	allowed string
	target  string
	asked   []string
}

func (f *fakeOutside) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	f.asked = append(f.asked, fmt.Sprintf("%s:%d", host, port))
	if host != f.allowed {
		return nil, fmt.Errorf("%s is not in this session's network allowlist", host)
	}
	return net.DialTimeout("tcp", f.target, 5*time.Second)
}

// echoServer answers anything with a fixed HTTP response, so a test can tell
// "the proxy connected me" from "the proxy said no".
func echoServer(t *testing.T) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				body := "seen:" + strings.TrimSpace(line)
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return ln.Addr().String()
}

// serveOne runs a proxy handler over an in-memory connection pair.
func serveOne(t *testing.T, serve func(context.Context, net.Conn, dialOutFunc), dial dialOutFunc) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		serve(context.Background(), server, dial)
	}()
	t.Cleanup(func() { client.Close() })
	return client
}

func TestHTTPProxyConnectReachesAllowedHost(t *testing.T) {
	target := echoServer(t)
	outside := &fakeOutside{allowed: "example.com", target: target}
	client := serveOne(t, serveHTTPProxy, outside.dial)

	client.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT to an allowed host answered %q, want 200", status)
	}
	// The tunnel is raw from here: whatever we write reaches the origin.
	if _, err := io.WriteString(client, "PING\r\n"); err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(br)
	if !strings.Contains(string(body), "seen:PING") {
		t.Errorf("tunnelled bytes did not reach the origin server: %q", body)
	}
	if len(outside.asked) != 1 || outside.asked[0] != "example.com:443" {
		t.Errorf("host asked to dial %v, want [example.com:443]", outside.asked)
	}
}

func TestHTTPProxyDeniedHostGetsAReadableRefusal(t *testing.T) {
	outside := &fakeOutside{allowed: "example.com", target: echoServer(t)}
	client := serveOne(t, serveHTTPProxy, outside.dial)

	client.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(client, "CONNECT google.com:443 HTTP/1.1\r\nHost: google.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied CONNECT answered %d, want 403", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	// The whole point of answering rather than dropping: the reason has to
	// survive into whatever the agent is reading.
	if !strings.Contains(string(body), "google.com") || !strings.Contains(string(body), "allowlist") {
		t.Errorf("refusal body %q does not say which host was denied or why", body)
	}
}

func TestHTTPProxyForwardsPlainHTTPInOriginForm(t *testing.T) {
	// apt fetches over plain HTTP, so the absolute-form request has to be
	// turned back into the origin form a server expects.
	outside := &fakeOutside{allowed: "archive.ubuntu.com", target: echoServer(t)}
	client := serveOne(t, serveHTTPProxy, outside.dial)

	client.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(client, "GET http://archive.ubuntu.com/ubuntu/dists/noble/Release HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if want := "seen:GET /ubuntu/dists/noble/Release HTTP/1.1"; !strings.Contains(string(body), want) {
		t.Errorf("origin server saw %q, want it to contain %q", body, want)
	}
	if len(outside.asked) != 1 || outside.asked[0] != "archive.ubuntu.com:80" {
		t.Errorf("host asked to dial %v, want [archive.ubuntu.com:80]", outside.asked)
	}
}

func TestSOCKS5ConnectByName(t *testing.T) {
	outside := &fakeOutside{allowed: "example.com", target: echoServer(t)}
	client := serveOne(t, serveSOCKS5, outside.dial)
	client.SetDeadline(time.Now().Add(10 * time.Second))

	// Greeting, then a CONNECT to a domain name — socks5h, so the name
	// reaches the policy check instead of an address resolved in here.
	client.Write([]byte{socks5Version, 1, socks5NoAuth})
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(client, greeting); err != nil {
		t.Fatal(err)
	}
	name := "example.com"
	req := []byte{socks5Version, socks5CmdConnect, 0, socks5AtypDomain, byte(len(name))}
	req = append(req, name...)
	req = append(req, 0x01, 0xbb) // 443
	client.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socks5Succeeded {
		t.Fatalf("SOCKS5 reply status %d, want %d", reply[1], socks5Succeeded)
	}
	io.WriteString(client, "PING\r\n")
	body, _ := io.ReadAll(client)
	if !strings.Contains(string(body), "seen:PING") {
		t.Errorf("SOCKS5 tunnel did not reach the origin: %q", body)
	}
	if len(outside.asked) != 1 || outside.asked[0] != "example.com:443" {
		t.Errorf("host asked to dial %v, want [example.com:443]", outside.asked)
	}
}

func TestSOCKS5DeniedHostIsRefusedByRuleset(t *testing.T) {
	outside := &fakeOutside{allowed: "example.com", target: echoServer(t)}
	client := serveOne(t, serveSOCKS5, outside.dial)
	client.SetDeadline(time.Now().Add(10 * time.Second))

	client.Write([]byte{socks5Version, 1, socks5NoAuth})
	io.ReadFull(client, make([]byte, 2))
	name := "google.com"
	req := []byte{socks5Version, socks5CmdConnect, 0, socks5AtypDomain, byte(len(name))}
	req = append(req, name...)
	req = append(req, 0x01, 0xbb)
	client.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socks5NotAllowed {
		t.Errorf("SOCKS5 reply status %d for a denied host, want %d (not allowed by ruleset)", reply[1], socks5NotAllowed)
	}
}

func TestProxyTargetDefaults(t *testing.T) {
	cases := []struct {
		name     string
		req      string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"connect with port", "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n", "api.anthropic.com", 443, false},
		{"connect without port", "CONNECT api.anthropic.com HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n", "api.anthropic.com", 443, false},
		{"absolute form", "GET http://pypi.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n", "pypi.org", 80, false},
		{"absolute form with port", "GET http://pypi.org:8080/simple/ HTTP/1.1\r\nHost: pypi.org:8080\r\n\r\n", "pypi.org", 8080, false},
		// A client that was not configured to use a proxy sends an origin
		// form request; there is no host in it to check, so it is refused.
		{"origin form", "GET /simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n", "", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.req)))
			if err != nil {
				t.Fatal(err)
			}
			host, port, err := proxyTarget(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("proxyTarget(%q) = %s:%d, want an error", tc.req, host, port)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Errorf("proxyTarget = %s:%d, want %s:%d", host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

// A dial that fails for a reason other than policy must still refuse rather
// than leave the client hanging on a tunnel that was never built.
func TestHTTPProxyUnreachableHostStillAnswers(t *testing.T) {
	dial := func(ctx context.Context, host string, port int) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	client := serveOne(t, serveHTTPProxy, dial)
	client.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		t.Fatal("a failed dial was answered with 200: the client would write into a tunnel that does not exist")
	}
}
