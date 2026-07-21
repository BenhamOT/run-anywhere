package session

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// StartOptions configures Start. Approval must already have happened —
// Start boots the VM; the digest gate lives with the caller (CLI, MCP).
type StartOptions struct {
	Root string
	Spec Spec
	// SecretValues are the resolved values for Spec.SecretNames. They
	// reach the daemon through its process environment only.
	SecretValues map[string]string
	// Progress receives boot log lines while waiting for readiness.
	Progress io.Writer
	// Timeout bounds the wait for the VM to become ready. The first boot
	// on a machine downloads the guest base image, so the default is
	// generous (15 minutes).
	Timeout time.Duration
}

// Start claims the session name, spawns the detached daemon process that
// owns the VM, and waits until the session is ready (or the daemon dies,
// in which case the log tail comes back in the error).
func Start(ctx context.Context, opts StartOptions) (*State, error) {
	spec := opts.Spec
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if opts.Progress == nil {
		opts.Progress = io.Discard
	}
	if opts.Timeout == 0 {
		opts.Timeout = 15 * time.Minute
	}

	// Claim the name: an alive daemon owns it; a dead one left a stale
	// dir we can reap.
	if st, err := LoadState(opts.Root, spec.Name); err == nil {
		if st.Alive() {
			return nil, fmt.Errorf("session %q is already running (pid %d) — pick another name or `sandbox stop %s` first", spec.Name, st.PID, spec.Name)
		}
		if err := Remove(opts.Root, spec.Name); err != nil {
			return nil, err
		}
	} else if _, statErr := os.Stat(Dir(opts.Root, spec.Name)); statErr == nil {
		// Dir exists but state is unreadable: also stale.
		if err := Remove(opts.Root, spec.Name); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(Dir(opts.Root, spec.Name), 0o755); err != nil {
		return nil, err
	}
	if err := SaveState(opts.Root, &State{Spec: spec, Created: time.Now(), Status: StatusStarting}); err != nil {
		return nil, err
	}

	logFile, err := os.OpenFile(LogPath(opts.Root, spec.Name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "sandbox-daemon", "--root", opts.Root, spec.Name)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	// New session: the daemon survives this process exiting.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// Secret values ride the child's environment — never argv, never disk.
	cmd.Env = os.Environ()
	for k, v := range opts.SecretValues {
		cmd.Env = append(cmd.Env, SecretEnvPrefix+k+"="+v)
	}
	if err := cmd.Start(); err != nil {
		Remove(opts.Root, spec.Name)
		return nil, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// Wait for readiness, streaming the boot log so multi-minute image
	// downloads and VM boots don't look hung.
	var logOffset int64
	tailLog := func() {
		f, err := os.Open(LogPath(opts.Root, spec.Name))
		if err != nil {
			return
		}
		defer f.Close()
		f.Seek(logOffset, io.SeekStart)
		n, _ := io.Copy(opts.Progress, f)
		logOffset += n
	}
	deadline := time.Now().Add(opts.Timeout)
	for {
		tailLog()
		st, err := LoadState(opts.Root, spec.Name)
		if err == nil {
			switch st.Status {
			case StatusReady:
				if _, err := Ping(opts.Root, spec.Name); err == nil {
					return st, nil
				}
			case StatusFailed:
				return nil, fmt.Errorf("session %q failed to start: %s\n%s", spec.Name, st.Error, logTail(opts.Root, spec.Name))
			}
		}
		select {
		case err := <-exited:
			tailLog()
			// Prefer the recorded failure reason over a bare exit code.
			if st, stErr := LoadState(opts.Root, spec.Name); stErr == nil && st.Status == StatusFailed {
				return nil, fmt.Errorf("session %q failed to start: %s\n%s", spec.Name, st.Error, logTail(opts.Root, spec.Name))
			}
			return nil, fmt.Errorf("session daemon exited before becoming ready (%v)\n%s", err, logTail(opts.Root, spec.Name))
		case <-ctx.Done():
			cmd.Process.Kill()
			Remove(opts.Root, spec.Name)
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			return nil, fmt.Errorf("session %q did not become ready within %s\n%s", spec.Name, opts.Timeout, logTail(opts.Root, spec.Name))
		}
	}
}

func logTail(root, name string) string {
	out, err := Logs(root, name, 15)
	if err != nil || out == "" {
		return "(no session log captured)"
	}
	return "--- session log (tail) ---\n" + out
}
