package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// ErrNotRunning means the session's daemon is gone (never started, crashed,
// or already stopped). Stale state dirs are cleaned up via Stop.
var ErrNotRunning = errors.New("session is not running")

func dial(root, name string) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", SocketPath(root, name), 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrNotRunning, err)
	}
	return conn, nil
}

// Ping asks the daemon for its current state, proving it is alive.
func Ping(root, name string) (*State, error) {
	conn, err := dial(root, name)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(request{Op: "ping"}); err != nil {
		return nil, err
	}
	var f frame
	if err := json.NewDecoder(conn).Decode(&f); err != nil {
		return nil, err
	}
	if !f.OK || f.State == nil {
		return nil, fmt.Errorf("session %s: bad ping reply", name)
	}
	return f.State, nil
}

// Pause suspends the session's guest: nothing inside runs, and nothing is
// lost. The VM keeps its memory, so `Resume` is far cheaper than a stop
// and a fresh boot.
func Pause(root, name string) (*State, error) {
	return lifecycleOp(root, name, "pause")
}

// unpause restarts a paused guest through the running daemon. Resume is
// the exported entry point — it also covers the stopped case, which needs
// a whole new daemon.
func unpause(root, name string) (*State, error) {
	return lifecycleOp(root, name, "resume")
}

// lifecycleOp sends a one-shot control request and returns the session
// state the daemon reports back.
func lifecycleOp(root, name, op string) (*State, error) {
	conn, err := dial(root, name)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Pausing and resuming wait behind any exec in flight, so this is
	// bounded by that command, not by the operation itself.
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	if err := json.NewEncoder(conn).Encode(request{Op: op}); err != nil {
		return nil, err
	}
	var f frame
	if err := json.NewDecoder(conn).Decode(&f); err != nil {
		return nil, err
	}
	if f.Error != "" {
		return nil, fmt.Errorf("session %s: %s", name, f.Error)
	}
	if !f.OK || f.State == nil {
		return nil, fmt.Errorf("session %s: bad %s reply", name, op)
	}
	return f.State, nil
}

// Exec runs one shell command in the session, streaming output to stdout
// and stderr, and returns the command's exit code. The session's approved
// policy applies; nothing about an Exec can widen it.
func Exec(ctx context.Context, root, name, shell string, stdout, stderr io.Writer) (int, error) {
	return stream(ctx, root, name, request{Op: "exec", Shell: shell}, stdout, stderr)
}

// Install runs the session runtime's package manager for pkgs inside the
// session. The daemon permits it only when the session was approved with
// registry egress (--registries); otherwise it returns an error telling
// the agent to propose the packages at preflight instead.
func Install(ctx context.Context, root, name string, pkgs []string, stdout, stderr io.Writer) (int, error) {
	return stream(ctx, root, name, request{Op: "install", Packages: pkgs}, stdout, stderr)
}

// stream sends one command-shaped request and relays its output frames
// until the daemon reports the exit code.
func stream(ctx context.Context, root, name string, req request, stdout, stderr io.Writer) (int, error) {
	conn, err := dial(root, name)
	if err != nil {
		return -1, err
	}
	defer conn.Close()
	// Closing the connection on ctx cancel makes the daemon kill the
	// guest command, so a Ctrl-C'd exec doesn't keep running unseen.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return -1, err
	}
	dec := json.NewDecoder(conn)
	for {
		var f frame
		if err := dec.Decode(&f); err != nil {
			if ctx.Err() != nil {
				return -1, ctx.Err()
			}
			return -1, fmt.Errorf("session %s: connection lost mid-exec: %w", name, err)
		}
		switch {
		case f.Stream == "stderr":
			stderr.Write(f.Data)
		case f.Stream == "stdout":
			stdout.Write(f.Data)
		case f.Done:
			if f.Error != "" {
				return f.Exit, errors.New(f.Error)
			}
			return f.Exit, nil
		}
	}
}

// ProcessOptions is what a caller can say about a managed process, for the
// two ops that write its record: StartProcess and EditProcess.
type ProcessOptions struct {
	// Command is the shell command line to run. Empty means "keep what the
	// session already recorded", which is what makes start-by-name an on/off
	// switch rather than a re-typing exercise, and what lets an edit change
	// only the autostart flag.
	Command string
	// Autostart marks the process to run again on every boot of the
	// environment. It is a pointer because a caller can decline to have an
	// opinion: nil keeps whatever the process was recorded with, so restarting
	// one by name does not silently switch off a setting the human was asked
	// about. Pass a false to turn it off on purpose.
	Autostart *bool
	// ReadyPort is a guest port to wait for before reporting that the process
	// started — so "start the server, then curl it" does not race the bind. 0
	// means "not mentioned" (keep what was recorded); negative clears it.
	ReadyPort int
	// ConfirmAutostart asserts that a human approved this process running
	// unattended on every boot. The daemon requires it only to ARM autostart
	// on a persistent environment; see daemon.checkAutostart.
	ConfirmAutostart bool
}

// StartProcess launches a named, supervised process inside the session and
// records it.
//
// The process runs under the session's approved policy, like any exec — it
// grants nothing new — but unlike an exec it has a name, a log of its own, a
// status, and a stop.
func StartProcess(ctx context.Context, root, name, process string, opts ProcessOptions) ([]ProcessStatus, error) {
	return processOp(ctx, root, name, request{
		Op: "start_process", Process: process, Shell: opts.Command,
		Autostart: opts.Autostart, ReadyPort: opts.ReadyPort,
		ConfirmAutostart: opts.ConfirmAutostart,
	}, 3*time.Minute)
}

// EditProcess changes what a process is recorded as — its command line, its
// readiness port, its autostart setting — without starting or stopping
// anything. Whatever is running keeps running, unchanged, until
// RestartProcess: the returned status says which, so a caller knows whether a
// restart is owed.
func EditProcess(ctx context.Context, root, name, process string, opts ProcessOptions) ([]ProcessStatus, error) {
	return processOp(ctx, root, name, request{
		Op: "edit_process", Process: process, Shell: opts.Command,
		Autostart: opts.Autostart, ReadyPort: opts.ReadyPort,
		ConfirmAutostart: opts.ConfirmAutostart,
	}, time.Minute)
}

// RestartProcess stops a managed process and starts it again with whatever it
// is recorded with now — the apply step for a change to the code it runs
// (files written into /app, an edited command, a freshly installed
// dependency), none of which reaches a server that is already up.
func RestartProcess(ctx context.Context, root, name, process string) ([]ProcessStatus, error) {
	return processOp(ctx, root, name, request{Op: "restart_process", Process: process}, 4*time.Minute)
}

// StopProcess takes a managed process down and records that it was
// deliberate, so it stays down across a resume even if it autostarts.
func StopProcess(ctx context.Context, root, name, process string) ([]ProcessStatus, error) {
	return processOp(ctx, root, name, request{Op: "stop_process", Process: process}, 3*time.Minute)
}

// ListProcesses reports every managed process the session knows about, each
// with a state probed from the guest rather than remembered from a pid.
func ListProcesses(ctx context.Context, root, name string) ([]ProcessStatus, error) {
	return processOp(ctx, root, name, request{Op: "list_processes"}, time.Minute)
}

// ProcessLogs returns the tail of one process's own log — not the session
// transcript, which interleaves every command.
func ProcessLogs(ctx context.Context, root, name, process string, lines int) (string, error) {
	conn, err := dial(root, name)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	if err := json.NewEncoder(conn).Encode(request{Op: "process_logs", Process: process, Lines: lines}); err != nil {
		return "", err
	}
	var f frame
	if err := json.NewDecoder(conn).Decode(&f); err != nil {
		return "", err
	}
	if f.Error != "" {
		return "", fmt.Errorf("session %s: %s", name, f.Error)
	}
	return string(f.Data), nil
}

// processOp does one request/response round-trip for the process ops. The
// deadline is generous because a launch waits for the process to prove it
// stayed up, and a stop waits for it to go down.
func processOp(ctx context.Context, root, name string, req request, timeout time.Duration) ([]ProcessStatus, error) {
	conn, err := dial(root, name)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()
	conn.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var f frame
	if err := json.NewDecoder(conn).Decode(&f); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if f.Error != "" {
		return nil, fmt.Errorf("session %s: %s", name, f.Error)
	}
	return f.Processes, nil
}

// fileOp does a one-frame request/response round-trip for the file ops.
func fileOp(root, name string, req request) (*frame, error) {
	conn, err := dial(root, name)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var f frame
	if err := json.NewDecoder(conn).Decode(&f); err != nil {
		return nil, err
	}
	if f.Error != "" {
		return nil, fmt.Errorf("session %s: %s", name, f.Error)
	}
	if !f.OK {
		return nil, fmt.Errorf("session %s: bad %s reply", name, req.Op)
	}
	return &f, nil
}

// WriteFile writes data to a workspace-relative path inside the
// session's /app mount, creating parent directories. Paths outside the
// workspace are refused by the daemon.
func WriteFile(root, name, path string, data []byte) error {
	_, err := fileOp(root, name, request{Op: "write_file", Path: path, Data: data})
	return err
}

// ReadFile reads a workspace-relative file from the session's /app mount.
func ReadFile(root, name, path string) ([]byte, error) {
	f, err := fileOp(root, name, request{Op: "read_file", Path: path})
	if err != nil {
		return nil, err
	}
	return f.Data, nil
}

// ListFiles lists one directory of the session's /app mount (path "" or
// "." is the workspace root). Non-recursive; agents walk as needed.
func ListFiles(root, name, path string) ([]FileEntry, error) {
	f, err := fileOp(root, name, request{Op: "list_files", Path: path})
	if err != nil {
		return nil, err
	}
	return f.Files, nil
}

// Stop asks a running daemon to shut down and waits for it to finish
// tearing the VM down. An ephemeral session is gone afterwards — its
// state dir disappears. A persistent environment is parked instead: the
// daemon records it as stopped and leaves its disk for `Resume`. Stale
// sessions — dead daemon, leftover dir — are cleaned up directly.
func Stop(ctx context.Context, root, name string) error {
	return stopSession(ctx, root, name, false)
}

// stopKeeping shuts the guest down but leaves the session dir behind — the
// workspace, the recorded processes, and a persistent environment's disk —
// because the caller is about to boot from it again under a newly approved
// policy. Only Update uses it: for a persistent environment an ordinary stop
// already keeps all this, and for an ephemeral one keep is the difference
// between an edit and a deletion.
func stopKeeping(ctx context.Context, root, name string) error {
	return stopSession(ctx, root, name, true)
}

func stopSession(ctx context.Context, root, name string, keep bool) error {
	st, err := LoadState(root, name)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no session named %q", name)
	}

	alive := err == nil && st.Alive(root)
	if alive {
		conn, dialErr := dial(root, name)
		if dialErr != nil {
			// The daemon is running but not answering — wedged before it
			// served its socket, or still booting. Waiting two minutes for
			// a stop request nobody received just hides that, so say what
			// is true and what the operator can do about it.
			return fmt.Errorf("session %q has a daemon (pid %d) that is not answering on %s — if it is still booting, retry in a moment; otherwise `kill %d`, then run this again (a persistent environment's disk is untouched either way)",
				name, st.PID, SocketPath(root, name), st.PID)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		json.NewEncoder(conn).Encode(request{Op: "stop", Keep: keep})
		var f frame
		json.NewDecoder(conn).Decode(&f)
		conn.Close()

		// Wait for the daemon to finish: the dir disappears for an
		// ephemeral session, and for a persistent one the recorded status
		// turns to stopped once the VM is down.
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(Dir(root, name)); errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if cur, err := LoadState(root, name); err == nil && cur.Status == StatusStopped {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
		return fmt.Errorf("session %s did not stop in time; its state dir remains at %s", name, Dir(root, name))
	}

	// Dead daemon and no durable state: just clean up the claim. A
	// persistent environment's dir is the environment — leave it for
	// Resume, and let Destroy be the only thing that deletes it. An update
	// keeps the dir for the same reason on either kind of session: it is
	// about to boot from it.
	if err == nil && (st.Spec.Persist || keep) {
		if st.Status != StatusStopped {
			st.Status = StatusStopped
			st.PID = 0
			st.Forwards = nil
			st.Stopped = time.Now()
			if keep {
				st.StopReason = StopForUpdate
			}
			return SaveState(root, st)
		}
		return nil
	}
	return Remove(root, name)
}

// Logs returns up to n trailing lines of the session log (n <= 0 means
// everything). The log holds boot progress plus every exec's transcript.
func Logs(root, name string, n int) (string, error) {
	b, err := os.ReadFile(LogPath(root, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("no session named %q", name)
	}
	if err != nil {
		return "", err
	}
	s := string(b)
	if n <= 0 {
		return s, nil
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n") + "\n", nil
}
