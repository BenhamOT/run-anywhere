package session

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"runanywhere/internal/sandbox"
	"runanywhere/internal/sandbox/sandboxtest"
)

// fakeGuest stands in for the part of a managed process that only exists
// inside the VM: something that keeps running after the launch returns, and a
// probe that reports whether it is still there. It reads the same scripts the
// daemon sends to a real guest, so the tests exercise the actual command
// shapes rather than a parallel implementation of them.
type fakeGuest struct {
	mu sync.Mutex
	// running is the set of processes the fake guest currently has up.
	running map[string]bool
	// failToStart names processes whose launch should report that they
	// exited immediately.
	failToStart map[string]bool
	// logs is what a process's log file contains.
	logs map[string]string
	// listening is the set of ports something in the fake guest has bound,
	// which is what a readiness wait asks about.
	listening map[int]bool
	// hold blocks any command whose text contains this substring, standing
	// in for a long foreground command holding the exec queue.
	hold      string
	holdUntil chan struct{}
}

func newFakeGuest() *fakeGuest {
	return &fakeGuest{
		running:     map[string]bool{},
		failToStart: map[string]bool{},
		logs:        map[string]string{},
		listening:   map[int]bool{},
		holdUntil:   make(chan struct{}),
	}
}

var (
	procNamePattern  = regexp.MustCompile(`/dev/shm/runanywhere-processes/([a-z0-9-]+)\.pid`)
	readyPortPattern = regexp.MustCompile(`:(\d+)\[\[:space:\]\]`)
)

func (g *fakeGuest) exec(cmd sandbox.Command) (int, error) {
	g.mu.Lock()
	hold := g.hold
	g.mu.Unlock()
	if hold != "" && strings.Contains(cmd.Shell, hold) {
		<-g.holdUntil
		return 0, nil
	}

	names := []string{}
	for _, m := range procNamePattern.FindAllStringSubmatch(cmd.Shell, -1) {
		names = append(names, m[1])
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case strings.Contains(cmd.Shell, "setsid sh -c"): // a launch
		if len(names) == 0 {
			return 1, nil
		}
		name := names[0]
		if g.failToStart[name] {
			return 1, nil // the launch's own probe found it gone
		}
		g.running[name] = true
		return 0, nil
	case strings.Contains(cmd.Shell, "kill -TERM -"): // a stop
		for _, n := range names {
			delete(g.running, n)
		}
		return 0, nil
	case strings.Contains(cmd.Shell, `running "$__ra_pid"`): // a status probe
		for _, n := range names {
			if g.running[n] {
				fmt.Fprintf(cmd.Stdout, "%s running 4242\n", n)
			} else {
				fmt.Fprintf(cmd.Stdout, "%s down\n", n)
			}
		}
		return 0, nil
	case strings.Contains(cmd.Shell, "ss -ltn"): // a readiness wait
		m := readyPortPattern.FindStringSubmatch(cmd.Shell)
		if m == nil {
			return 1, nil
		}
		port := 0
		fmt.Sscanf(m[1], "%d", &port)
		if g.listening[port] {
			return 0, nil
		}
		return 1, nil
	case strings.Contains(cmd.Shell, "tail -n"): // a log tail
		for name, text := range g.logs {
			if strings.Contains(cmd.Shell, "/"+name+".log") {
				fmt.Fprint(cmd.Stdout, text)
			}
		}
		return 0, nil
	}
	return 0, nil
}

// guestDaemon boots a test daemon whose backend behaves like a guest that can
// actually hold a process up.
func guestDaemon(t *testing.T, spec Spec) (string, *sandboxtest.Backend, *fakeGuest) {
	t.Helper()
	guest := newFakeGuest()
	root, err := os.MkdirTemp("", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	backend := startTestDaemonWithGuest(t, root, spec, guest)
	return root, backend, guest
}

func startTestDaemonWithGuest(t *testing.T, root string, spec Spec, guest *fakeGuest) *sandboxtest.Backend {
	t.Helper()
	return startTestDaemonIn(t, root, spec, func(b *sandboxtest.Backend) {
		b.ExecFunc = guest.exec
	})
}

func TestManagedProcessStartsListsAndStops(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	statuses, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "uv run uvicorn app:app --port 8000"})
	if err != nil {
		t.Fatalf("start_process: %v", err)
	}
	if len(statuses) != 1 || statuses[0].State != ProcRunning {
		t.Fatalf("start returned %+v, want one running process", statuses)
	}
	if statuses[0].LogPath == "" {
		t.Error("a managed process must have a log of its own")
	}

	// "Is it running?" is answered by asking the guest, not by trusting the
	// record: kill it behind the daemon's back and the answer changes.
	listed, err := ListProcesses(ctx, root, "work")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].State != ProcRunning || listed[0].Name != "web" {
		t.Fatalf("list = %+v, want web running", listed)
	}

	guest.mu.Lock()
	delete(guest.running, "web")
	guest.mu.Unlock()
	listed, err = ListProcesses(ctx, root, "work")
	if err != nil {
		t.Fatal(err)
	}
	// Nobody stopped it, so it is not "stopped" — it went down on its own,
	// and that difference is the point of recording the intent separately.
	if listed[0].State != ProcExited {
		t.Errorf("state = %q, want %q for a process that died on its own", listed[0].State, ProcExited)
	}

	// Start it again by name alone: the command is part of the record.
	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{}); err != nil {
		t.Fatalf("restarting a known process by name: %v", err)
	}
	if _, err := StopProcess(ctx, root, "work", "web"); err != nil {
		t.Fatal(err)
	}
	listed, _ = ListProcesses(ctx, root, "work")
	if len(listed) != 1 || listed[0].State != ProcStopped {
		t.Fatalf("list after stop = %+v, want web stopped", listed)
	}
	// The record survives the stop, which is what lets it be started again
	// and what keeps `sandbox list` able to mention it at all.
	st, err := LoadState(root, "work")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Processes) != 1 || !st.Processes[0].Stopped {
		t.Errorf("state.json processes = %+v, want one recorded as stopped", st.Processes)
	}
}

func TestStartProcessRejectsDuplicatesAndBadNames(t *testing.T) {
	root, _, _ := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "sleep 100"}); err != nil {
		t.Fatal(err)
	}
	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "sleep 100"}); err == nil {
		t.Error("starting an already-running process should be refused, not silently doubled")
	}
	if _, err := StartProcess(ctx, root, "work", "Web Server", ProcessOptions{Command: "sleep 100"}); err == nil {
		t.Error("a process name outside the safe alphabet should be refused")
	}
	if _, err := StartProcess(ctx, root, "work", "unknown", ProcessOptions{}); err == nil {
		t.Error("starting an unknown process with no command should be refused")
	}
}

// A process that falls over immediately is a failure the caller hears about,
// with the log that explains it — not a success followed by silence.
func TestStartProcessReportsAnImmediateExit(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	guest.mu.Lock()
	guest.failToStart["web"] = true
	guest.logs["web"] = "Address already in use\n"
	guest.mu.Unlock()

	_, err := StartProcess(context.Background(), root, "work", "web", ProcessOptions{Command: "serve --port 8000"})
	if err == nil {
		t.Fatal("a process that exited immediately should be reported as a failure")
	}
	if !strings.Contains(err.Error(), "Address already in use") {
		t.Errorf("the failure should carry the process log; got %v", err)
	}
}

func TestProcessLogsComeBackSeparately(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()
	guest.mu.Lock()
	guest.logs["web"] = "INFO: Uvicorn running on http://0.0.0.0:8000\n"
	guest.mu.Unlock()

	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve"}); err != nil {
		t.Fatal(err)
	}
	out, err := ProcessLogs(ctx, root, "work", "web", 50)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Uvicorn running") {
		t.Errorf("process log = %q, want the process's own output", out)
	}
	if _, err := ProcessLogs(ctx, root, "work", "nosuch", 50); err == nil {
		t.Error("logs for an unknown process should be an error an agent can act on")
	}
}

// The queue is for the commands an agent runs. A supervised process must not
// sit in it — nor may asking whether it is running, which is exactly the
// question you want answered when the queue is busy.
func TestProcessOpsDoNotWaitOnTheExecQueue(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve"}); err != nil {
		t.Fatal(err)
	}

	// Occupy the exec queue with a command that will not finish on its own.
	guest.mu.Lock()
	guest.hold = "long-build"
	guest.mu.Unlock()
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		Exec(ctx, root, "work", "long-build", &bytes.Buffer{}, &bytes.Buffer{})
	}()
	t.Cleanup(func() {
		close(guest.holdUntil)
		<-execDone
	})
	waitForHolder(t, root, "work")

	done := make(chan error, 1)
	go func() {
		_, err := ListProcesses(ctx, root, "work")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("list_processes while the queue is busy: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("list_processes waited on the exec queue")
	}
}

// A caller that has to queue is told what it is queued behind, instead of
// hanging with no output at all.
func TestBusyExecQueueTellsTheCaller(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	guest.mu.Lock()
	guest.hold = "pytest -q"
	guest.mu.Unlock()
	first := make(chan struct{})
	go func() {
		defer close(first)
		Exec(ctx, root, "work", "pytest -q", &bytes.Buffer{}, &bytes.Buffer{})
	}()
	waitForHolder(t, root, "work")

	var out, errOut syncBuffer
	second := make(chan struct{})
	go func() {
		defer close(second)
		Exec(ctx, root, "work", "echo hi", &out, &errOut)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(errOut.String(), "another command is running") {
		if time.Now().After(deadline) {
			t.Fatalf("a queued exec said nothing; stderr was %q", errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(errOut.String(), "pytest -q") {
		t.Errorf("the notice must name what holds the queue; got %q", errOut.String())
	}
	close(guest.holdUntil)
	<-first
	<-second
}

// syncBuffer is a buffer the test can read while an exec is still writing to
// it — the notice arrives while the command is still queued, which is the
// whole point of it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitForHolder blocks until an exec is actually in flight, so a test that
// depends on a busy queue is not racing the goroutine that made it busy.
func waitForHolder(t *testing.T, root, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var out, errOut syncBuffer
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		Exec(ctx, root, name, "probe", &out, &errOut)
		cancel()
		if strings.Contains(errOut.String(), "another command is running") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no command ever took the exec queue")
}

// Fault C: a box whose whole job is to keep something running must not be
// shut down for the crime of nobody talking to it.
func TestRunningProcessKeepsTheSessionAlive(t *testing.T) {
	spec := testSpec(t, "alive")
	spec.IdleSeconds = 1
	root, _, guest := guestDaemon(t, spec)

	if _, err := StartProcess(context.Background(), root, "alive", "web", ProcessOptions{Command: "serve"}); err != nil {
		t.Fatal(err)
	}
	// Well past the idle timeout, with no client contact at all.
	time.Sleep(3 * time.Second)
	if _, err := Ping(root, "alive"); err != nil {
		t.Fatalf("a session with a process running was idled out: %v", err)
	}

	// Once the work is gone, the old rule applies again: an abandoned box
	// still dies.
	guest.mu.Lock()
	delete(guest.running, "web")
	guest.mu.Unlock()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(Dir(root, "alive")); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a session with nothing running should still idle out")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// "Why is my thing off?" has to be answerable without grepping a log.
func TestStopReasonIsRecorded(t *testing.T) {
	spec := persistentSpec("box")
	spec.IdleSeconds = 1
	root, _, _ := guestDaemon(t, spec)

	deadline := time.Now().Add(15 * time.Second)
	for {
		st, err := LoadState(root, "box")
		if err == nil && st.Status == StatusStopped {
			if st.StopReason != StopIdle {
				t.Fatalf("stop reason = %q, want %q", st.StopReason, StopIdle)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the environment never parked")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// And an explicit stop is recorded as one, so the two are told apart.
	spec.IdleSeconds = 0
	startTestDaemonWithGuest(t, root, spec, newFakeGuest())
	if err := Stop(context.Background(), root, "box"); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(root, "box")
	if err != nil {
		t.Fatal(err)
	}
	if st.StopReason != StopRequested {
		t.Errorf("stop reason = %q, want %q", st.StopReason, StopRequested)
	}
}

// autostartArg builds StartProcess's tri-state autostart argument. A nil is
// what both real surfaces send when the caller said nothing about it, which
// is why most calls in these tests pass one.
func autostartArg(v bool) *bool { return &v }

// Restarting a process by name must bring back the process that was
// recorded, not a quietly different one. Command and ReadyPort always did;
// Autostart did not, so a crashed server started again by name stopped
// coming back on the next boot — a setting a human had been asked about,
// dropped with nothing said.
func TestRestartByNameKeepsAutostart(t *testing.T) {
	spec := persistentSpec("box")
	root, _, guest := guestDaemon(t, spec)
	ctx := context.Background()

	guest.mu.Lock()
	guest.listening[8000] = true
	guest.mu.Unlock()

	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Command: "serve --port 8000", Autostart: autostartArg(true), ReadyPort: 8000, ConfirmAutostart: true}); err != nil {
		t.Fatal(err)
	}
	// It dies on its own — a crash, not a stop, so nothing recorded intent.
	guest.mu.Lock()
	delete(guest.running, "web")
	guest.mu.Unlock()

	// Brought back the way a CLI without --autostart, or an MCP call with no
	// autostart field, asks for it: command omitted, no opinion offered.
	statuses, err := StartProcess(ctx, root, "box", "web", ProcessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 {
		t.Fatalf("start returned %d processes, want 1", len(statuses))
	}
	switch {
	case !statuses[0].Autostart:
		t.Error("restarting by name cleared autostart — the next boot would not bring the work back")
	case statuses[0].Command != "serve --port 8000":
		t.Errorf("command = %q, want the recorded one", statuses[0].Command)
	case statuses[0].ReadyPort != 8000:
		t.Errorf("ready port = %d, want the recorded 8000", statuses[0].ReadyPort)
	}

	// The record is what a later boot reads, so assert it there too rather
	// than only in the reply.
	st, err := LoadState(root, "box")
	if err != nil {
		t.Fatal(err)
	}
	if i := findProcess(st.Processes, "web"); i < 0 || !st.Processes[i].Autostart {
		t.Error("state.json lost autostart on a restart by name")
	}
}

// Switching autostart off has to stay possible, and an explicit false is the
// only way to say it: it is what separates "I did not mention autostart" from
// "I want it off", which a plain bool cannot express.
func TestExplicitFalseClearsAutostart(t *testing.T) {
	spec := persistentSpec("box")
	root, _, guest := guestDaemon(t, spec)
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Command: "serve", Autostart: autostartArg(true), ConfirmAutostart: true}); err != nil {
		t.Fatal(err)
	}
	guest.mu.Lock()
	delete(guest.running, "web")
	guest.mu.Unlock()

	statuses, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Autostart: autostartArg(false)})
	if err != nil {
		t.Fatal(err)
	}
	if statuses[0].Autostart {
		t.Error("an explicit autostart=false did not switch it off")
	}

	// And it stays off across the boot it was about.
	if err := Stop(ctx, root, "box"); err != nil {
		t.Fatal(err)
	}
	startTestDaemonWithGuest(t, root, spec, newFakeGuest())
	listed, err := ListProcesses(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range listed {
		if p.Name == "web" && p.State == ProcRunning {
			t.Error("a process whose autostart was switched off came back on the next boot")
		}
	}
}

// Resume brings the work back, not just the box — but only the work that was
// marked for it, and only what was not deliberately switched off.
func TestAutostartProcessesComeBackOnResume(t *testing.T) {
	spec := persistentSpec("box")
	root, _, _ := guestDaemon(t, spec)
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Command: "serve --port 8000", Autostart: autostartArg(true), ConfirmAutostart: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := StartProcess(ctx, root, "box", "once", ProcessOptions{Command: "one-off-job"}); err != nil {
		t.Fatal(err)
	}
	if _, err := StartProcess(ctx, root, "box", "worker", ProcessOptions{Command: "worker", Autostart: autostartArg(true), ConfirmAutostart: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := StopProcess(ctx, root, "box", "worker"); err != nil {
		t.Fatal(err)
	}
	if err := Stop(ctx, root, "box"); err != nil {
		t.Fatal(err)
	}

	// A new boot: nothing is running in the guest, and the pid files a real
	// guest kept in tmpfs are gone with it.
	next := newFakeGuest()
	startTestDaemonWithGuest(t, root, spec, next)

	listed, err := ListProcesses(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, p := range listed {
		states[p.Name] = p.State
	}
	if states["web"] != ProcRunning {
		t.Errorf("autostart process web = %q, want %q after a resume", states["web"], ProcRunning)
	}
	if states["once"] == ProcRunning {
		t.Error("a process not marked autostart came back on its own")
	}
	if states["worker"] != ProcStopped {
		t.Errorf("worker = %q — a process stopped on purpose must stay stopped across a resume", states["worker"])
	}
}

// The loop this whole primitive exists for is "start the server, then curl
// it". A start that returned while the server was still binding would lose
// that race for no reason the agent could see.
func TestStartProcessWaitsForItsPort(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	guest.mu.Lock()
	guest.listening[8000] = true
	guest.mu.Unlock()
	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve --port 8000", ReadyPort: 8000}); err != nil {
		t.Fatalf("start with a ready port that is listening: %v", err)
	}

	// A port that never opens is reported — and the process is left running,
	// because it is: killing it would throw away the log that explains it.
	guest.mu.Lock()
	guest.logs["silent"] = "bound to the wrong interface\n"
	guest.mu.Unlock()
	_, err := StartProcess(ctx, root, "work", "silent", ProcessOptions{Command: "serve --port 9999", ReadyPort: 9999})
	if err == nil {
		t.Fatal("a process that never listened should be reported")
	}
	if !strings.Contains(err.Error(), "nothing was listening on port 9999") {
		t.Errorf("unhelpful error: %v", err)
	}
	listed, listErr := ListProcesses(ctx, root, "work")
	if listErr != nil {
		t.Fatal(listErr)
	}
	states := map[string]string{}
	for _, p := range listed {
		states[p.Name] = p.State
	}
	if states["silent"] != ProcRunning {
		t.Errorf("silent = %q, want it still running and stoppable by name", states["silent"])
	}
}

// A managed process grants nothing: it is not in the digest, and a session
// that has one is no less zero-grant than it was.
func TestManagedProcessIsNotAGrant(t *testing.T) {
	spec := Spec{Name: "z"}
	before := spec.Digest()
	if !spec.ZeroGrant() {
		t.Fatal("the fixture spec should be zero-grant")
	}
	root, _, _ := guestDaemon(t, spec)
	if _, err := StartProcess(context.Background(), root, "z", "web", ProcessOptions{Command: "serve", Autostart: autostartArg(true), ConfirmAutostart: true}); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(root, "z")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Processes) != 1 {
		t.Fatalf("processes = %+v, want the one that was started", st.Processes)
	}
	if st.Spec.Digest() != before || !st.Spec.ZeroGrant() {
		t.Error("starting a process changed the session's approved policy")
	}
}

// The approval screen has to stop promising things the daemon no longer does:
// a persistent environment can be given work that outlives the conversation,
// and the idle line can no longer claim it stops after 30 minutes flat.
func TestPersistentApprovalMentionsProcesses(t *testing.T) {
	spec := persistentSpec("box")
	out := spec.Render()
	for _, want := range []string{"long-running processes", "autostart", "nothing running"} {
		if !strings.Contains(out, want) {
			t.Errorf("approval summary missing %q:\n%s", want, out)
		}
	}
}

// Editing a process changes the record, not what is running. Both halves
// matter: the edit has to stick, and the server that is up has to stay up
// running the command it started with — an edit that silently swapped the
// running process would be a restart nobody asked for, and one that silently
// dropped the edit would be a change nobody made.
func TestEditProcessLeavesTheRunningProcessAlone(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve --port 8000"}); err != nil {
		t.Fatal(err)
	}
	statuses, err := EditProcess(ctx, root, "work", "web", ProcessOptions{
		Command: "serve --port 9000", ReadyPort: 9000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 {
		t.Fatalf("edit returned %d processes, want 1", len(statuses))
	}
	switch {
	case statuses[0].Command != "serve --port 9000":
		t.Errorf("command = %q, want the edited one", statuses[0].Command)
	case statuses[0].ReadyPort != 9000:
		t.Errorf("ready port = %d, want the edited 9000", statuses[0].ReadyPort)
	case statuses[0].State != ProcRunning:
		// The reply's state is how a caller learns a restart is owed.
		t.Errorf("state = %q, want %q — the old process is still up", statuses[0].State, ProcRunning)
	}

	// The edit is in the record a later boot reads, not only in the reply.
	st, err := LoadState(root, "work")
	if err != nil {
		t.Fatal(err)
	}
	if i := findProcess(st.Processes, "web"); i < 0 || st.Processes[i].Command != "serve --port 9000" {
		t.Error("state.json did not keep the edited command")
	}
	// And the guest was never asked to stop or start anything.
	guest.mu.Lock()
	up := guest.running["web"]
	guest.mu.Unlock()
	if !up {
		t.Error("editing a process took the running one down")
	}

	// Editing a process that does not exist is an error, not a creation: a
	// typo must not silently record a process nothing ever started.
	if _, err := EditProcess(ctx, root, "work", "wieb", ProcessOptions{Command: "serve"}); err == nil {
		t.Error("editing an unknown process succeeded")
	}
	// And an edit that says nothing is a mistake worth reporting.
	if _, err := EditProcess(ctx, root, "work", "web", ProcessOptions{}); err == nil {
		t.Error("an edit with nothing to change succeeded")
	}
}

// A restart is the apply step for anything that changed inside the box, so it
// has to run what the process is recorded with NOW.
func TestRestartProcessRunsTheEditedCommand(t *testing.T) {
	root, _, guest := guestDaemon(t, testSpec(t, "work"))
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve --port 8000"}); err != nil {
		t.Fatal(err)
	}
	if _, err := EditProcess(ctx, root, "work", "web", ProcessOptions{Command: "serve --port 9000"}); err != nil {
		t.Fatal(err)
	}
	statuses, err := RestartProcess(ctx, root, "work", "web")
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].State != ProcRunning {
		t.Fatalf("restart returned %+v, want one running process", statuses)
	}
	if statuses[0].Command != "serve --port 9000" {
		t.Errorf("restarted with %q, want the edited command", statuses[0].Command)
	}
	guest.mu.Lock()
	up := guest.running["web"]
	guest.mu.Unlock()
	if !up {
		t.Error("the process is not running after a restart")
	}
}

// A restart un-flips the off switch: a process that was stopped on purpose
// and then restarted is running on purpose, so the next boot must bring it
// back. Leaving Stopped set would make restart a way to lose an autostart
// silently — the same class of bug as a restart-by-name dropping it.
func TestRestartClearsTheDeliberateStop(t *testing.T) {
	spec := persistentSpec("box")
	root, _, guest := guestDaemon(t, spec)
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{
		Command: "serve", Autostart: autostartArg(true), ConfirmAutostart: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := StopProcess(ctx, root, "box", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := RestartProcess(ctx, root, "box", "web"); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(root, "box")
	if err != nil {
		t.Fatal(err)
	}
	i := findProcess(st.Processes, "web")
	if i < 0 {
		t.Fatal("the process record disappeared")
	}
	if st.Processes[i].Stopped {
		t.Error("a restarted process is still recorded as stopped on purpose — the next boot would leave it down")
	}

	// Prove it by taking the box down and bringing it back.
	if err := Stop(ctx, root, "box"); err != nil {
		t.Fatal(err)
	}
	guest.mu.Lock()
	guest.running = map[string]bool{}
	guest.mu.Unlock()
	startTestDaemonWithGuest(t, root, spec, guest)
	listed, err := ListProcesses(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range listed {
		if p.Name == "web" && p.State != ProcRunning {
			t.Errorf("web is %q after a resume, want running — the restart's intent was lost", p.State)
		}
	}
}

// Autostart on a persistent environment is the one process decision a human
// has to be asked about, because it is agent-authored code running unattended
// on every boot. Arming it needs the caller to say the human agreed;
// everything else about a process needs nothing.
func TestArmingAutostartOnAPersistentEnvironmentNeedsConfirmation(t *testing.T) {
	root, _, _ := guestDaemon(t, persistentSpec("box"))
	ctx := context.Background()

	_, err := StartProcess(ctx, root, "box", "web", ProcessOptions{
		Command: "serve", Autostart: autostartArg(true),
	})
	if err == nil {
		t.Fatal("autostart was armed on a persistent environment with nobody asked")
	}
	if !strings.Contains(err.Error(), "confirm_autostart") {
		t.Errorf("error %q does not say how to proceed once the human has approved", err)
	}
	// The refusal must not have recorded the process either way.
	st, err := LoadState(root, "box")
	if err != nil {
		t.Fatal(err)
	}
	if findProcess(st.Processes, "web") >= 0 {
		t.Error("a refused start recorded the process anyway")
	}

	// Without autostart it just runs.
	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Command: "serve"}); err != nil {
		t.Fatalf("a process with no autostart should need no ceremony: %v", err)
	}
	// Arming it later, with the human's yes, works — and switching it back off
	// needs nothing, because taking it away asks nothing of anyone.
	if _, err := EditProcess(ctx, root, "box", "web", ProcessOptions{
		Autostart: autostartArg(true), ConfirmAutostart: true,
	}); err != nil {
		t.Fatalf("arming autostart with confirmation failed: %v", err)
	}
	if _, err := EditProcess(ctx, root, "box", "web", ProcessOptions{Autostart: autostartArg(false)}); err != nil {
		t.Errorf("switching autostart off should need no confirmation: %v", err)
	}
	// Re-stating an autostart that is already on is not arming it, so a
	// restart by name must not start demanding a fresh yes.
	if _, err := EditProcess(ctx, root, "box", "web", ProcessOptions{
		Autostart: autostartArg(true), ConfirmAutostart: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{Autostart: autostartArg(true)}); err != nil {
		if !strings.Contains(err.Error(), "already running") {
			t.Errorf("re-stating an autostart that is already on demanded a new confirmation: %v", err)
		}
	}
}

// A session that keeps no disk has no next boot to replay anything on, so
// autostart there asks nothing of a human.
func TestArmingAutostartNeedsNothingWithoutADisk(t *testing.T) {
	root, _, _ := guestDaemon(t, testSpec(t, "work"))
	if _, err := StartProcess(context.Background(), root, "work", "web", ProcessOptions{
		Command: "serve", Autostart: autostartArg(true),
	}); err != nil {
		t.Errorf("autostart on an ephemeral session should need no confirmation: %v", err)
	}
}

// TestReadyScriptNeedsOnlyGrep pins the readiness check's fallback: the
// linuxns base image carries neither ss nor netstat, so the script must be
// able to answer from /proc/net/tcp{,6} with grep alone — with the port in
// uppercase hex, which is how the kernel prints it there.
func TestReadyScriptNeedsOnlyGrep(t *testing.T) {
	s := readyScript(8000)
	for _, want := range []string{"/proc/net/tcp", "/proc/net/tcp6", ":1F40 ", "ss -ltn"} {
		if !strings.Contains(s, want) {
			t.Errorf("readyScript(8000) is missing %q:\n%s", want, s)
		}
	}
}
