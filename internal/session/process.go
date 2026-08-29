package session

import (
	"fmt"
	"strings"
	"time"
)

// Managed processes: the long-running work a box exists to do.
//
// An `exec` means "run this and wait for it to finish". A dev server, a
// worker, a scheduled job is the opposite — it is supposed to keep running,
// and the exec that launched it is merely how the code got in there. Smuggled
// past the exec model as `nohup … &` it leaves nothing behind that knows it
// exists: no status, no log of its own, no way to stop it that isn't a
// reconstructed pkill pattern, and nothing that brings it back when the
// environment is resumed. A managed process is that missing record.
//
// A managed process is NOT a new grant. It runs the commands an exec could
// already run, under the same approved policy: same egress, same secrets,
// same mount, same phase. Nothing here belongs in ZeroGrant, Render or
// Digest — with one deliberate exception on the approval screen, where a
// persistent environment now says that processes can be marked to start
// again on every boot, because that is a new fact about what resuming one
// does even though it widens nothing.

// Guest-side layout for a managed process.
//
// The log is durable, on the guest's OWN disk rather than the /app mount —
// the same reason toolchain state stays off it (small-file IO over virtio-fs
// is slow and flaky), plus a process's output belongs to the box rather than
// to the user's repo. It survives a stop, so "what happened before it went
// down?" has an answer after a resume.
//
// The pid does the opposite: it lives in /dev/shm, a tmpfs, so it is gone on
// every boot by construction. That is the same reasoning as the daemon's
// flock — a pid only means something inside the boot that assigned it, and a
// process status that trusted a number across a reboot would report a
// long-dead pid as "running". Nothing has to remember to clean it up.
const (
	guestProcLogDir = "$HOME/.runanywhere/processes"
	guestProcRunDir = "/dev/shm/runanywhere-processes"
)

// ProcessLogPath and processPIDPath are guest paths. Both interpolate the
// process name into a double-quoted shell word, which is safe precisely
// because ValidateProcessName has already restricted it to lowercase
// letters, digits and hyphens.
func ProcessLogPath(name string) string { return guestProcLogDir + "/" + name + ".log" }
func processPIDPath(name string) string { return guestProcRunDir + "/" + name + ".pid" }

// ManagedProcess is what a session records about one supervised process. It
// lives in state.json, so it outlives the daemon that started it — which is
// what lets a resumed environment bring its work back with it.
type ManagedProcess struct {
	// Name identifies the process in every command; it also names its log.
	Name string `json:"name"`
	// Command is the shell command line the process runs, exactly as an
	// exec would have run it.
	Command string `json:"command"`
	// Autostart replays this process when the environment boots again, so a
	// user's "start" means the process rather than the VM. Opt-in: a
	// process is agent-authored code written after the human approved the
	// policy, and while it can reach nothing new, it running unattended on
	// every boot is a fact someone should have asked for.
	//
	// Opt-in governs how it is switched ON. Once recorded it survives a
	// restart by name, like Command and ReadyPort, and only an explicit
	// false clears it: a setting a human was asked about must not evaporate
	// because a crashed process was brought back without re-stating it.
	Autostart bool `json:"autostart,omitempty"`
	// LogPath is where the process's own stdout/stderr go inside the guest.
	LogPath string `json:"log_path"`
	// Started is when it was last launched.
	Started time.Time `json:"started"`
	// ReadyPort, when set, is the guest port the process is expected to
	// listen on. start waits for it before reporting success, so the loop
	// this whole primitive exists for — start the server, then curl it —
	// does not race the server's bind. It is recorded so a restart on
	// resume waits the same way.
	ReadyPort int `json:"ready_port,omitempty"`
	// Stopped records that it was stopped on purpose. A process stopped on
	// purpose stays stopped across a resume even with Autostart — that is
	// what makes stop an off switch rather than a pause, and it is why the
	// record survives the stop instead of being deleted.
	Stopped   bool      `json:"stopped,omitempty"`
	StoppedAt time.Time `json:"stopped_at,omitempty"`
}

// Process status values, as reported by list_processes.
const (
	// ProcRunning: the guest says it is up.
	ProcRunning = "running"
	// ProcStopped: stopped on purpose, and it stays that way.
	ProcStopped = "stopped"
	// ProcExited: nobody stopped it and it is gone — it crashed, or it
	// finished on its own. The distinction is the whole point of recording
	// the intent separately from the liveness probe.
	ProcExited = "exited"
	// ProcUnknown: the guest could not be asked — it is paused, so nothing
	// inside it is running or gone, only suspended. Saying "stopped" here
	// would be a claim the probe never made.
	ProcUnknown = "unknown"
)

// ProcessStatus is one row of a list_processes reply: what the session
// recorded, plus what the guest says about it right now.
type ProcessStatus struct {
	ManagedProcess
	// State is ProcRunning, ProcStopped, ProcExited or ProcUnknown.
	State string `json:"state"`
	// PID is the guest pid of the process's session leader, when it is
	// running. Diagnostics only: liveness is always the probe, never this
	// number remembered from an earlier boot.
	PID int `json:"pid,omitempty"`
}

// ValidateProcessName keeps a process name to the same alphabet as a session
// name. It becomes a filename in the guest and is interpolated into the shell
// commands below, so this is a security boundary as well as an ergonomic one.
func ValidateProcessName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("process name %q must be lowercase letters, digits, and hyphens (max 41 chars)", name)
	}
	return nil
}

// launchScript starts one managed process in the guest.
//
// Shape, and why:
//   - setsid gives it a session of its own, so it is not in the exec's
//     process tree: cancelling or finishing the launch cannot take it down,
//     and stopping it later has one session to aim at rather than a pid whose
//     children have reparented to init.
//   - stdin from /dev/null and stdout/stderr to its own log file mean it
//     holds none of the exec channel's pipes — the launch returns as soon as
//     it is up, and it never interleaves its output with a command
//     transcript.
//   - the launch verifies the process is actually alive before reporting
//     success, because "it started" and "it stayed up for a second" are
//     different claims and an agent needs the second one.
func launchScript(p ManagedProcess) string {
	log := `"` + ProcessLogPath(p.Name) + `"`
	pid := `"` + processPIDPath(p.Name) + `"`
	// The process's own shell: record the session leader, then run the
	// command. $$ is the session id too, since setsid made this shell lead
	// its own session.
	inner := fmt.Sprintf("echo $$ > %s\n%s\n", pid, p.Command)
	return strings.Join([]string{
		fmt.Sprintf(`mkdir -p "%s" '%s' || exit 1`, guestProcLogDir, guestProcRunDir),
		fmt.Sprintf(`printf '\n=== runanywhere: starting %%s at %%s ===\n' %s "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" >> %s`, shQuote(p.Name), log),
		fmt.Sprintf(`setsid sh -c %s </dev/null >> %s 2>&1 &`, shQuote(inner), log),
		// Give it a moment to fall over on its own (a bad command line, a
		// port already taken) so the failure lands on the caller of
		// start_process rather than in a log nobody reads.
		`sleep 1`,
		probeScript(p.Name),
	}, "\n")
}

// readyWaitSeconds bounds the wait for a process's port to start listening.
const readyWaitSeconds = 30

// readyScript waits for something in the guest to be listening on port.
//
// "The process is alive" and "the process is ready" are different claims, and
// for a server only the second one is useful: the canonical agent loop is
// start the dev server, THEN curl it, and a start that returns while the
// server is still importing its framework makes that first curl fail for no
// reason the agent can see. A port is the one readiness signal that needs no
// per-framework knowledge.
//
// The check must not depend on ss or netstat: the vz guest (Ubuntu cloud
// image) carries ss, but the linuxns base image carries neither, and there
// the old ss-or-netstat check reported "nothing was listening" for every
// server that was in fact listening (found 2026-08-29 by the Behave
// integration suite on its first real run). /proc/net/tcp{,6} is the
// fallback: present in every Linux guest, readable with grep alone. The
// port is hex there, the local address is 8 hex chars on tcp and 32 on
// tcp6, and state 0A is LISTEN.
func readyScript(port int) string {
	portHex := fmt.Sprintf("%04X", port)
	return fmt.Sprintf(`__ra_n=0
while [ "$__ra_n" -lt %d ]; do
  if (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -qE ':%d[[:space:]]'; then exit 0; fi
  if grep -qsE '^[[:space:]]*[0-9]+: [0-9A-F]{8}:%s [0-9A-F]{8}:[0-9A-F]{4} 0A' /proc/net/tcp; then exit 0; fi
  if grep -qsE '^[[:space:]]*[0-9]+: [0-9A-F]{32}:%s [0-9A-F]{32}:[0-9A-F]{4} 0A' /proc/net/tcp6; then exit 0; fi
  sleep 1
  __ra_n=$((__ra_n+1))
done
exit 1`, readyWaitSeconds, port, portHex, portHex)
}

// probeScript asks the guest whether one process is alive, exiting 0 when it
// is. The pid file cannot outlive a boot (tmpfs), and the sid check makes a
// recycled pid harmless: the process led its own session, so a different
// process wearing its number is not a session leader under it.
func probeScript(name string) string {
	pid := `"` + processPIDPath(name) + `"`
	return fmt.Sprintf(`__ra_pid=$(cat %s 2>/dev/null) || exit 1
[ -n "$__ra_pid" ] || exit 1
[ "$(ps -o sid= -p "$__ra_pid" 2>/dev/null | tr -d ' ')" = "$__ra_pid" ] || exit 1
exit 0`, pid)
}

// statusScript probes every recorded process in one command and prints
// "<name> <running|stopped> [pid]" per line. One round trip, and it is
// deliberately cheap enough to run outside the exec queue: a box whose queue
// is busy must still be able to answer "is my thing running?".
func statusScript(names []string) string {
	var b strings.Builder
	for _, name := range names {
		pid := `"` + processPIDPath(name) + `"`
		fmt.Fprintf(&b, `__ra_pid=$(cat %s 2>/dev/null || true)
if [ -n "$__ra_pid" ] && [ "$(ps -o sid= -p "$__ra_pid" 2>/dev/null | tr -d ' ')" = "$__ra_pid" ]; then
  echo %s running "$__ra_pid"
else
  echo %s down
fi
`, pid, shQuote(name), shQuote(name))
	}
	return b.String()
}

// parseStatus reads statusScript's output back. An unparseable or missing
// line means "not running": the probe is the authority, and silence from it
// is not evidence of life.
func parseStatus(out string) map[string]int {
	live := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != "running" {
			continue
		}
		pid := 0
		if len(fields) >= 3 {
			fmt.Sscanf(fields[2], "%d", &pid)
		}
		live[fields[0]] = pid
	}
	return live
}

// stopScript takes one process down: TERM the whole session, wait for it,
// then KILL whatever is left. Signalling the session rather than the pid is
// what reaches the children a server forks.
func stopScript(name string) string {
	pid := `"` + processPIDPath(name) + `"`
	return fmt.Sprintf(`__ra_pid=$(cat %s 2>/dev/null || true)
rm -f %s 2>/dev/null
[ -n "$__ra_pid" ] || exit 0
[ "$(ps -o sid= -p "$__ra_pid" 2>/dev/null | tr -d ' ')" = "$__ra_pid" ] || exit 0
kill -TERM -"$__ra_pid" 2>/dev/null
pkill -TERM -s "$__ra_pid" 2>/dev/null
__ra_n=0
while [ "$__ra_n" -lt 20 ]; do
  ps -o sid= -p "$__ra_pid" >/dev/null 2>&1 || exit 0
  sleep 0.5
  __ra_n=$((__ra_n+1))
done
kill -KILL -"$__ra_pid" 2>/dev/null
pkill -KILL -s "$__ra_pid" 2>/dev/null
exit 0`, pid, pid)
}

// logScript tails a process's own log — the thing `sandbox logs` cannot give
// you, because that is the daemon's transcript of every command interleaved.
func logScript(name string, lines int) string {
	if lines <= 0 {
		lines = 200
	}
	log := `"` + ProcessLogPath(name) + `"`
	return fmt.Sprintf(`[ -f %s ] || { echo "(no log yet for process %s)"; exit 0; }
tail -n %d %s`, log, name, lines, log)
}

// findProcess returns the index of the named process in a recorded list, or
// -1.
func findProcess(procs []ManagedProcess, name string) int {
	for i := range procs {
		if procs[i].Name == name {
			return i
		}
	}
	return -1
}
