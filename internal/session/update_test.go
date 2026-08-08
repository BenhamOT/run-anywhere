package session

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/sandbox/sandboxtest"
)

// applyUpdate performs an update the way session.Update does, minus the one
// step a test binary cannot take: Update boots the new policy through Start,
// which spawns this executable as a detached daemon. Everything before that —
// the keep-the-dir stop, the wait for the lock, the carrying claim that
// re-binds the disk — is the real code path, and the daemon then boots
// in-process over exactly the state it produced.
func applyUpdate(t *testing.T, root string, next Spec, guest *fakeGuest) *State {
	t.Helper()
	ctx := context.Background()
	if st, err := LoadState(root, next.Name); err == nil && st.Alive(root) {
		if err := stopKeeping(ctx, root, next.Name); err != nil {
			t.Fatalf("stopping %q for the update: %v", next.Name, err)
		}
		if err := waitNotAlive(ctx, root, next.Name, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := claim(root, next, true); err != nil {
		t.Fatalf("claiming %q for the update: %v", next.Name, err)
	}
	if guest == nil {
		guest = newFakeGuest()
	}
	runTestDaemon(t, root, next, func(b *sandboxtest.Backend) { b.ExecFunc = guest.exec })
	st, err := LoadState(root, next.Name)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A stop that keeps the dir is what makes an ephemeral session updatable at
// all: the ordinary stop deletes it, workspace and process records included.
func TestStopKeepingLeavesAnEphemeralSessionBehind(t *testing.T) {
	spec := Spec{Name: "work"} // repo-less: the daemon makes a scratch workspace
	root, _ := startTestDaemon(t, spec)
	ctx := context.Background()

	// Something in the workspace, so "the dir survived" means something the
	// user would notice.
	if err := WriteFile(root, "work", "notes.txt", []byte("work in progress")); err != nil {
		t.Fatal(err)
	}

	if err := stopKeeping(ctx, root, "work"); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(root, "work")
	if err != nil {
		t.Fatalf("a kept stop removed the session's state: %v", err)
	}
	if st.Status != StatusStopped {
		t.Errorf("status = %q, want %q", st.Status, StatusStopped)
	}
	if st.StopReason != StopForUpdate {
		t.Errorf("stop reason = %q, want %q — a box parked by an update must say so", st.StopReason, StopForUpdate)
	}
	body, err := os.ReadFile(filepath.Join(WorkspaceDir(root, "work"), "notes.txt"))
	if err != nil || string(body) != "work in progress" {
		t.Errorf("the workspace did not survive a stop that promised to keep it: %v", err)
	}

	// And the ordinary stop still deletes an ephemeral session, which is the
	// contract everything else relies on.
	startTestDaemonIn(t, root, spec)
	if err := Stop(ctx, root, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Dir(root, "work")); !os.IsNotExist(err) {
		t.Error("a plain stop kept an ephemeral session's dir")
	}
}

// The headline security property: after an update, the disk belongs to the
// newly approved policy and to nothing else — including the policy it had
// five minutes ago.
func TestUpdateRebindsTheDiskToTheApprovedPolicy(t *testing.T) {
	prev := persistentSpec("box")
	root, _ := startTestDaemon(t, prev)

	next := prev
	next.AllowHosts = append([]string{"api.github.com"}, prev.AllowHosts...)
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}

	st := applyUpdate(t, root, next, nil)

	if got := st.Spec.Digest(); got != next.Digest() {
		t.Errorf("the box is running %s, want the approved %s", got, next.Digest())
	}
	if st.Digest != next.Digest() {
		t.Errorf("recorded binding = %s, want the new policy's %s — the disk is still bound to the old approval", st.Digest, next.Digest())
	}
	if st.Updated.IsZero() {
		t.Error("an updated box does not record when its policy changed")
	}

	// The old policy is now the wrong one for this disk, exactly as any other
	// unapproved policy would be.
	if err := stopKeeping(context.Background(), root, "box"); err != nil {
		t.Fatal(err)
	}
	if err := waitNotAlive(context.Background(), root, "box", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := claim(root, prev, false); err == nil {
		t.Error("the policy this environment was updated AWAY from could still re-attach to its disk")
	}
	// …and the new one can.
	if _, err := claim(root, next, false); err != nil {
		t.Errorf("the approved policy could not re-attach to the environment it was approved for: %v", err)
	}
}

// An update keeps what the box already is. For a persistent environment that
// means the disk's provisioning and the work recorded on it; the alternative
// is an edit that quietly costs the operator a rebuild.
func TestUpdateKeepsProvisioningAndProcesses(t *testing.T) {
	prev := persistentSpec("box")
	prev.Runtime = "python3"
	if err := prev.Validate(); err != nil {
		t.Fatal(err)
	}
	root, _, guest := guestDaemon(t, prev)
	ctx := context.Background()

	if _, err := StartProcess(ctx, root, "box", "web", ProcessOptions{
		Command: "serve", Autostart: autostartArg(true), ConfirmAutostart: true,
	}); err != nil {
		t.Fatal(err)
	}

	next := prev
	next.ForwardPorts = []int{8080}
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	// The box the update boots is a fresh one, so nothing in it is running
	// until something restarts it. Clearing the fake guest is what makes the
	// assertion below about the autostart replay rather than about a stale map.
	guest.mu.Lock()
	guest.running = map[string]bool{}
	guest.mu.Unlock()

	st := applyUpdate(t, root, next, guest)

	if st.Provisioned == nil || st.Provisioned.Runtime != "python3" {
		t.Errorf("the update forgot what the disk already has provisioned: %+v", st.Provisioned)
	}
	i := findProcess(st.Processes, "web")
	if i < 0 {
		t.Fatal("the update dropped the environment's recorded processes")
	}
	if !st.Processes[i].Autostart {
		t.Error("the update dropped a process's autostart setting")
	}
	// Autostart means it comes back on the boot the update performs — under
	// the new policy, which is why the approval screen says so.
	statuses, err := ListProcesses(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range statuses {
		if p.Name == "web" && p.State != ProcRunning {
			t.Errorf("process web is %q after the update's restart, want running", p.State)
		}
	}
}

// A session with no disk is rebuilt by an update, and that is fine — but the
// files it was working on live on the host, and losing those to a policy edit
// would be a deletion nobody asked for.
func TestUpdateKeepsAnEphemeralWorkspace(t *testing.T) {
	prev := Spec{Name: "work", ForwardPorts: []int{8080}}
	root, _ := startTestDaemon(t, prev)

	if err := WriteFile(root, "work", "src/app.py", []byte("print('hi')")); err != nil {
		t.Fatal(err)
	}

	next := prev
	next.AllowHosts = []string{"example.com"}
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	st := applyUpdate(t, root, next, nil)

	body, err := ReadFile(root, "work", "src/app.py")
	if err != nil || string(body) != "print('hi')" {
		t.Errorf("a policy update deleted the session's workspace files: %v", err)
	}
	// Nothing durable was provisioned, because there is no disk to have
	// provisioned it on: a rebuilt box installs its runtime again.
	if st.Provisioned != nil {
		t.Errorf("an ephemeral session recorded provisioning it cannot keep: %+v", st.Provisioned)
	}
}

// Dropping --persist would delete a disk, and destroy is the only thing
// allowed to do that.
func TestUpdateRefusesToDropPersistence(t *testing.T) {
	prev := persistentSpec("box")
	next := prev
	next.Persist = false
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	err := CheckUpdatable(&State{Spec: prev}, next)
	if err == nil {
		t.Fatal("an update was allowed to turn persistence off, which deletes the disk on the next stop")
	}
	if !strings.Contains(err.Error(), "sandbox destroy") {
		t.Errorf("error %q does not name the command that is allowed to do this", err)
	}

	// And it has to be refused before anything is rendered, not only before it
	// is applied: RenderUpdate would otherwise show a human a "disk is KEPT"
	// line describing the exact thing this edit would falsify, spend their yes
	// on it, and only then fail. The exported check is what both surfaces call
	// up front; this pins that it is the same answer Update gives.
	if out := next.RenderUpdate(prev, nil); !strings.Contains(out, "KEPT") {
		t.Fatalf("RenderUpdate no longer assumes persistence survives, so this test is checking the wrong hazard:\n%s", out)
	}
}

func TestUpdateOnAMissingSession(t *testing.T) {
	root, err := os.MkdirTemp("", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })

	spec := Spec{Name: "nope", ForwardPorts: []int{8080}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err = Update(context.Background(), UpdateOptions{Root: root, Spec: spec})
	if err == nil {
		t.Fatal("updating a session that does not exist succeeded")
	}
	if !strings.Contains(err.Error(), "sandbox start") {
		t.Errorf("error %q does not tell an agent what to do instead", err)
	}
}

// The diff is what a human actually checks, so it has to classify a change
// the way the security story does: reach added, or only reach removed.
func TestDiffSpecsClassifiesWidening(t *testing.T) {
	base := Spec{Name: "work", Runtime: "python3", AllowHosts: []string{"example.com"}}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}

	widening := map[string]func(*Spec){
		"a host":            func(s *Spec) { s.AllowHosts = []string{"example.com", "evil.example"} },
		"registries":        func(s *Spec) { s.AllowRegistries = true },
		"a package":         func(s *Spec) { s.Packages = []string{"requests"} },
		"a capability":      func(s *Spec) { s.Capabilities = []string{"llm-anthropic"} },
		"a secret":          func(s *Spec) { s.SecretNames = []string{"TOKEN"} },
		"a forwarded port":  func(s *Spec) { s.ForwardPorts = []int{8080} },
		"a host directory":  func(s *Spec) { s.RepoDir = "/tmp" },
		"a disk that lasts": func(s *Spec) { s.Persist = true },
	}
	for name, mutate := range widening {
		next := base
		mutate(&next)
		if err := next.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		changes := DiffSpecs(base, next)
		if len(changes) == 0 {
			t.Errorf("adding %s produced no diff", name)
			continue
		}
		if !Widens(changes) {
			t.Errorf("adding %s was not reported as widening: %+v", name, changes)
		}
	}

	narrowing := map[string]Spec{
		"removing the only host": {Name: "work", Runtime: "python3"},
		"swapping one host for none but adding a runtime knob": {
			Name: "work", Runtime: "node",
		},
	}
	for name, next := range narrowing {
		if err := next.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		changes := DiffSpecs(base, next)
		if len(changes) == 0 {
			t.Errorf("%s produced no diff", name)
			continue
		}
		if Widens(changes) {
			t.Errorf("%s was reported as widening: %+v", name, changes)
		}
	}

	// A re-spelling is not a change, for the same reason it is not a new
	// digest.
	respelled := Spec{Name: "work", Runtime: "python3", AllowHosts: []string{"EXAMPLE.com."}}
	if err := respelled.Validate(); err != nil {
		t.Fatal(err)
	}
	if changes := DiffSpecs(base, respelled); len(changes) != 0 {
		t.Errorf("re-spelling a host read as a policy change: %+v", changes)
	}
}

// The approval screen has to say the two things a human cannot see for
// themselves: what the box carries into the new policy, and that autostarted
// work will run under it unattended.
func TestRenderUpdateNamesWhatIsCarriedOver(t *testing.T) {
	prev := persistentSpec("box")
	next := prev
	next.AllowHosts = []string{"api.github.com"}
	next.Packages = nil
	next.Runtime = "python3"
	prev.Runtime = "python3"
	prev.Packages = []string{"requests"}
	for _, s := range []*Spec{&prev, &next} {
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	procs := []ManagedProcess{{Name: "web", Command: "serve", Autostart: true}}

	out := next.RenderUpdate(prev, procs)
	for _, want := range []string{
		"policy update",
		"What changes:",
		"Carried over",
		"web",                   // the process by name
		"unattended",            // and what it will do on the restart
		"installed on THIS one", // a dropped package is not uninstalled
		"resulting policy",      // the destination, in full
	} {
		if !strings.Contains(out, want) {
			t.Errorf("update summary is missing %q:\n%s", want, out)
		}
	}
}
