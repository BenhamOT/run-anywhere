package vz

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"runanywhere/internal/sandbox"
)

// generateSSHKey makes an ephemeral ed25519 keypair for one VM: the signer
// stays in memory on the host, the authorized_keys line goes into the
// cloud-init seed. Nothing is persisted (unless debug mode writes the
// returned private key out), so a stopped VM is unreachable.
func generateSSHKey() (ssh.Signer, string, ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, "", nil, err
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		return nil, "", nil, err
	}
	authorized := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	return signer, authorized, priv, nil
}

// dialSSH keeps trying until sshd inside the guest accepts the connection
// or ctx expires. First boot includes cloud-init user creation, so early
// refusals and auth failures are expected and retried.
func dialSSH(ctx context.Context, addr string, signer ssh.Signer) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User: guestUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		// The VM is on a host-local NAT subnet and the keypair is
		// ephemeral per boot; there is no host key to pin yet.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out waiting for SSH at %s: %w (last error: %v)", addr, ctx.Err(), lastErr)
		case <-time.After(2 * time.Second):
		}
		client, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			return client, nil
		}
		lastErr = err
	}
}

// buildScript wraps a manifest command for execution in the guest: run
// from the app dir with the sandbox env exported. ~/.local/bin is on PATH
// because toolchain bootstrappers (uv) install there.
func buildScript(spec sandbox.Spec, cmd sandbox.Command, guestAppDir string) string {
	var b strings.Builder
	b.WriteString(`export PATH="$HOME/.local/bin:$PATH"` + "\n")
	fmt.Fprintf(&b, "cd %s || exit 97\n", shellQuote(guestAppDir))
	// Expandable env first (double-quoted: $VAR expands, secrets never
	// travel here), then literal env (single-quoted) which can shadow.
	for _, kv := range mergedEnv(spec.ExpandEnv, nil) {
		fmt.Fprintf(&b, "export %s\n", shellQuoteExpand(kv))
	}
	for _, kv := range mergedEnv(spec.Env, cmd.ExtraEnv) {
		fmt.Fprintf(&b, "export %s\n", shellQuote(kv))
	}
	b.WriteString(cmd.Shell)
	b.WriteString("\n")
	return b.String()
}

func mergedEnv(base, extra map[string]string) []string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	kvs := make([]string, 0, len(merged))
	for k, v := range merged {
		kvs = append(kvs, k+"="+v)
	}
	return kvs
}

// shellQuote single-quotes s for POSIX sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteExpand double-quotes s, escaping everything except $ so
// variable references like $HOME still expand in the guest.
func shellQuoteExpand(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return `"` + s + `"`
}

// runScript executes script in a fresh SSH session and returns its exit
// code, mirroring sandbox.Instance.Exec semantics.
func runScript(ctx context.Context, client *ssh.Client, script string, stdout, stderr io.Writer) (int, error) {
	session, err := client.NewSession()
	if err != nil {
		return -1, err
	}
	defer session.Close()
	session.Stdout = stdout
	session.Stderr = stderr

	if err := session.Start(script); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case <-ctx.Done():
		session.Signal(ssh.SIGKILL)
		session.Close()
		<-done
		return -1, ctx.Err()
	case err := <-done:
		if err == nil {
			return 0, nil
		}
		var exitErr *ssh.ExitError
		if ok := asExitError(err, &exitErr); ok {
			return exitErr.ExitStatus(), nil
		}
		return -1, err
	}
}

func asExitError(err error, target **ssh.ExitError) bool {
	e, ok := err.(*ssh.ExitError)
	if ok {
		*target = e
	}
	return ok
}

// forwarder proxies a host listener to a guest port through the SSH
// connection (direct-tcpip), the same mechanism as `ssh -L`.
type forwarder struct {
	ln net.Listener
}

// startForward listens on 127.0.0.1 (preferring the same port number as
// the guest, falling back to an ephemeral one) and tunnels each accepted
// connection to 127.0.0.1:guestPort inside the guest.
func startForward(client *ssh.Client, guestPort int) (*forwarder, string, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
	if err != nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, "", err
		}
	}
	f := &forwarder{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go func() {
				defer conn.Close()
				remote, err := client.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
				if err != nil {
					return
				}
				defer remote.Close()
				go io.Copy(remote, conn)
				io.Copy(conn, remote)
			}()
		}
	}()
	return f, ln.Addr().String(), nil
}

func (f *forwarder) Close() error { return f.ln.Close() }
