package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Liveness: is the daemon that owns this session still running?
//
// A recorded pid is not enough to answer that. The pid was assigned in
// whatever boot the daemon started in, so after the host restarts it can
// belong to an unrelated process — and then a dead session reports itself
// running, `resume` refuses to boot it, and `stop` waits two minutes for a
// daemon that no longer exists. For a persistent environment that is not a
// stale claim to reap, it is the user's box, so getting this wrong wedges
// something they cannot afford to delete by hand.
//
// So a running daemon holds an exclusive flock on daemon.lock for its whole
// life, and liveness is "does anyone still hold it". The kernel releases
// the lock when the process dies, however it dies, and locks never survive
// a reboot — which makes both the pid-reuse and the restart cases correct
// by construction rather than by probability.
//
// (flock is unix-only, as is the syscall.Kill fallback below; this file is
// where a Windows port has to supply its own answer.)

func lockPath(root, name string) string { return filepath.Join(Dir(root, name), "daemon.lock") }

// holdLock claims a session's daemon lock for the life of this process.
// The returned file must stay open — closing it, or exiting, releases the
// lock and with it the session's claim on the name.
func holdLock(root, name string) (*os.File, error) {
	f, err := os.OpenFile(lockPath(root, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("session %q already has a running daemon: %w", name, err)
	}
	return f, nil
}

// lockHeld reports whether a live process holds the session's daemon lock.
// known is false when the question could not be answered — an unreadable
// lock file, or a filesystem without working flock — leaving the caller to
// fall back to the pid probe.
func lockHeld(root, name string) (held, known bool) {
	f, err := os.OpenFile(lockPath(root, name), os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		// No daemon ever locked this session, or its dir has been
		// cleaned up. Either way nothing is holding it.
		return false, true
	}
	if err != nil {
		return false, false
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	switch {
	case err == nil:
		// We took it, so nobody else had it: the daemon is gone.
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false, true
	case errors.Is(err, syscall.EWOULDBLOCK):
		return true, true
	default:
		return false, false
	}
}
