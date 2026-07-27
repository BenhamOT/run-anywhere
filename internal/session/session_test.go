package session

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/sandbox/sandboxtest"
)

func testSpec(t *testing.T, name string) Spec {
	t.Helper()
	return Spec{
		Name:            name,
		RepoDir:         t.TempDir(),
		AllowHosts:      []string{"api.anthropic.com"},
		AllowRegistries: true,
	}
}

func TestSpecValidate(t *testing.T) {
	bad := []Spec{
		{Name: "Work", RepoDir: "/x"},    // uppercase
		{Name: "wo rk", RepoDir: "/x"},   // space
		{Name: "-work", RepoDir: "/x"},   // leading hyphen
		{Name: "../evil", RepoDir: "/x"}, // traversal
		{Name: "w", RepoDir: "/x", ForwardPorts: []int{0}},
		{Name: "w", Runtime: "cobol74"},                                      // unknown runtime
		{Name: "w", Runtime: "bash", Packages: []string{"x"}},                // no package manager
		{Name: "w", Runtime: "python3", Packages: []string{"; rm -rf /"}},    // unsafe name
		{Name: "w", Runtime: "python3", Packages: []string{"--index-url=x"}}, // flag smuggling
	}
	for _, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("Validate(%+v) accepted an invalid spec", s)
		}
	}
	ok := []Spec{
		{Name: "work-2", RepoDir: "/x", ForwardPorts: []int{8000}},
		{Name: "scratch"}, // repo-less: the daemon creates a workspace
		{Name: "py", Runtime: "python3"},
		{Name: "py-pkgs", Runtime: "python3", Packages: []string{"requests", "numpy==2.1"}},
	}
	for _, s := range ok {
		if err := s.Validate(); err != nil {
			t.Errorf("Validate(%+v) rejected a valid spec: %v", s, err)
		}
	}
}

func TestZeroGrant(t *testing.T) {
	zero := []Spec{
		{Name: "z"},
		{Name: "z", Runtime: "python3", SetEnv: map[string]string{"K": "v"}, IdleSeconds: 60, MaxAgeSeconds: 600},
	}
	for _, s := range zero {
		if !s.ZeroGrant() {
			t.Errorf("ZeroGrant(%+v) = false, want true", s)
		}
	}
	granting := []Spec{
		{Name: "g", RepoDir: "/x"},
		{Name: "g", AllowHosts: []string{"example.com"}},
		{Name: "g", AllowRegistries: true},
		{Name: "g", Runtime: "python3", Packages: []string{"requests"}},
		{Name: "g", SecretNames: []string{"KEY"}},
		{Name: "g", ForwardPorts: []int{8000}},
	}
	for _, s := range granting {
		if s.ZeroGrant() {
			t.Errorf("ZeroGrant(%+v) = true, want false", s)
		}
	}
}

func TestSpecDigest(t *testing.T) {
	s := testSpec(t, "work")
	base := s.Digest()
	if base != s.Digest() {
		t.Fatal("digest not deterministic")
	}

	widened := s
	widened.AllowHosts = append([]string{"evil.example"}, s.AllowHosts...)
	if widened.Digest() == base {
		t.Error("digest ignored an allowlist change")
	}

	withPkgs := s
	withPkgs.Runtime = "python3"
	withPkgs.Packages = []string{"requests"}
	if withPkgs.Digest() == base {
		t.Error("digest ignored a package change — packages are a grant")
	}

	// With packages declared, the runtime selects the manager that resolves
	// the approved names, so a manager change (pip→npm) MUST change the
	// digest — otherwise an approved `pip install requests` could start as
	// `npm install requests`, a different package.
	npmPkgs := withPkgs
	npmPkgs.Runtime = "node"
	if npmPkgs.Digest() == withPkgs.Digest() {
		t.Error("digest ignored the package manager — pip and npm resolve the same name differently")
	}
	// A same-manager runtime swap (python3 ↔ python+uv, both pip) must not
	// force re-approval: nothing about the approved packages changed.
	uvPkgs := withPkgs
	uvPkgs.Runtime = "python+uv"
	if uvPkgs.Digest() != withPkgs.Digest() {
		t.Error("digest changed for a same-manager runtime swap (python3↔python+uv, both pip)")
	}

	renamed := s
	renamed.Name = "other"
	renamed.IdleSeconds = 60
	renamed.MaxAgeSeconds = 3600
	renamed.Runtime = "python3"
	if renamed.Digest() != base {
		t.Error("digest should not cover the name, timeouts, or runtime — with no packages, they grant no capability")
	}
}

func TestSpecRenderShowsPolicy(t *testing.T) {
	s := testSpec(t, "work")
	s.SecretNames = []string{"ANTHROPIC_API_KEY"}
	s.ForwardPorts = []int{8000}
	s.Runtime = "python3"
	s.Packages = []string{"requests", "numpy"}
	out := s.Render()
	// testSpec sets AllowRegistries with an allowlist. Because registries-on
	// disables the firewall entirely, the summary MUST state egress is fully
	// open and MUST NOT imply the allowlist still constrains it — that gap is
	// exactly the approval-legibility bug this pins.
	for _, want := range []string{"ALL egress", "adds nothing", "api.anthropic.com", "ANTHROPIC_API_KEY", "8000", s.RepoDir, "requests, numpy", "pip"} {
		if !strings.Contains(out, want) {
			t.Errorf("Render() missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "registries only") {
		t.Errorf("Render() still uses the misleading \"registries only\" wording:\n%s", out)
	}
}

// startTestDaemon runs the daemon in-process against the fake backend,
// exactly as the launcher would have set it up: state written, log file
// as stdout is skipped (in-process), socket served from a temp root.
func startTestDaemon(t *testing.T, spec Spec) (root string, backend *sandboxtest.Backend) {
	t.Helper()
	// Not t.TempDir(): the test name lands in that path, and the session
	// socket must stay under the unix socket path limit (104 on darwin).
	root, err := os.MkdirTemp("", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.MkdirAll(Dir(root, spec.Name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(root, &State{Spec: spec, Created: time.Now(), Status: StatusStarting}); err != nil {
		t.Fatal(err)
	}
	// The daemon logs execs via fmt.Printf; create the log file so Logs
	// has something to read even though output goes to the test's stdout.
	os.WriteFile(LogPath(root, spec.Name), []byte("boot\n"), 0o600)

	backend = sandboxtest.New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunDaemon(ctx, root, spec.Name, backend) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("daemon did not exit on ctx cancel")
		}
	})

	// Wait for ready.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := Ping(root, spec.Name); err == nil {
			return root, backend
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited during startup: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon never became ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDaemonExecStreamsAndAppliesPolicy(t *testing.T) {
	spec := testSpec(t, "work")
	root, backend := startTestDaemon(t, spec)

	var out, errOut bytes.Buffer
	code, err := Exec(context.Background(), root, "work", "echo hi", &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	if len(backend.Created) != 1 {
		t.Fatalf("backend.Created = %d, want 1", len(backend.Created))
	}
	created := backend.Created[0]
	if created.RepoDir != spec.RepoDir {
		t.Errorf("RepoDir = %q, want %q", created.RepoDir, spec.RepoDir)
	}
	if len(created.Network.AllowHosts) != 1 || created.Network.AllowHosts[0] != "api.anthropic.com" {
		t.Errorf("AllowHosts = %v", created.Network.AllowHosts)
	}
	if len(backend.Execs) != 1 {
		t.Fatalf("Execs = %d, want 1", len(backend.Execs))
	}
	if got := backend.Execs[0]; got.Shell != "echo hi" || !got.AllowRegistries {
		t.Errorf("exec = %+v, want shell 'echo hi' with the session's AllowRegistries=true", got)
	}
}

func TestDaemonExecReportsExitCode(t *testing.T) {
	spec := testSpec(t, "fail")
	root, backend := startTestDaemon(t, spec)
	backend.ExecResults = map[string]int{"false": 3}

	code, err := Exec(context.Background(), root, "fail", "false", &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 {
		t.Fatalf("exit = %d, want 3", code)
	}
}

func TestDaemonStopTearsDown(t *testing.T) {
	spec := testSpec(t, "stopme")
	root, backend := startTestDaemon(t, spec)

	if err := Stop(context.Background(), root, "stopme"); err != nil {
		t.Fatal(err)
	}
	if backend.Closed == 0 {
		t.Error("stop did not close the sandbox instance")
	}
	if _, err := os.Stat(Dir(root, "stopme")); !os.IsNotExist(err) {
		t.Error("stop did not remove the session dir")
	}
	if _, err := Ping(root, "stopme"); err == nil {
		t.Error("daemon still answering after stop")
	}
}

func TestDaemonIdleTimeout(t *testing.T) {
	spec := testSpec(t, "idle")
	spec.IdleSeconds = 1
	root, backend := startTestDaemon(t, spec)

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(Dir(root, "idle")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle session was never reaped")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if backend.Closed == 0 {
		t.Error("idle shutdown did not close the sandbox instance")
	}
}

func TestRepoLessSessionUsesScratchWorkspace(t *testing.T) {
	spec := Spec{Name: "scratch"}
	root, backend := startTestDaemon(t, spec)

	want := WorkspaceDir(root, "scratch")
	if len(backend.Created) != 1 || backend.Created[0].RepoDir != want {
		t.Fatalf("mounted %q at /app, want the scratch workspace %q", backend.Created[0].RepoDir, want)
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Fatalf("workspace dir was not created: %v", err)
	}
	st, err := Ping(root, "scratch")
	if err != nil {
		t.Fatal(err)
	}
	if st.Workspace != want {
		t.Errorf("state.Workspace = %q, want %q", st.Workspace, want)
	}

	// Clean stop removes the workspace with the session.
	if err := Stop(context.Background(), root, "scratch"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Error("workspace survived a clean stop")
	}
}

func TestFileOps(t *testing.T) {
	spec := Spec{Name: "files"}
	root, _ := startTestDaemon(t, spec)

	if err := WriteFile(root, "files", "sub/hello.txt", []byte("hi\n")); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFile(root, "files", "sub/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hi\n" {
		t.Errorf("ReadFile = %q", b)
	}
	files, err := ListFiles(root, "files", "sub")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name != "hello.txt" || files[0].Size != 3 || files[0].Dir {
		t.Errorf("ListFiles = %+v", files)
	}
	if files, err := ListFiles(root, "files", ""); err != nil || len(files) != 1 || !files[0].Dir {
		t.Errorf("ListFiles(root) = %+v, %v", files, err)
	}
}

func TestFileOpsStayInsideWorkspace(t *testing.T) {
	spec := Spec{Name: "jail"}
	root, _ := startTestDaemon(t, spec)

	for _, p := range []string{"/etc/passwd", "../outside.txt", "a/../../outside.txt"} {
		if err := WriteFile(root, "jail", p, []byte("x")); err == nil {
			t.Errorf("WriteFile(%q) escaped the workspace", p)
		}
		if _, err := ReadFile(root, "jail", p); err == nil {
			t.Errorf("ReadFile(%q) escaped the workspace", p)
		}
	}

	// A symlink planted inside the workspace (as guest code could do via
	// /app) must not let a read follow it out onto the host.
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("host data"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := WorkspaceDir(root, "jail")
	if err := os.Symlink(secret, filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(root, "jail", "link"); err == nil {
		t.Error("ReadFile followed a symlink out of the workspace")
	}
	if err := os.Symlink(outside, filepath.Join(ws, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(root, "jail", "dirlink/planted.txt", []byte("x")); err == nil {
		t.Error("WriteFile followed a dir symlink out of the workspace")
	}
}

func TestRuntimeProvisioning(t *testing.T) {
	spec := Spec{Name: "rt", Runtime: "python+uv"}
	root, backend := startTestDaemon(t, spec)

	// The uv setup step ran before ready, with install-phase egress.
	if len(backend.Execs) != 1 {
		t.Fatalf("Execs = %d, want 1 provisioning step", len(backend.Execs))
	}
	setup := backend.Execs[0]
	if !strings.Contains(setup.Shell, "astral.sh/uv") || !setup.AllowRegistries {
		t.Errorf("provisioning exec = %+v, want the uv installer with AllowRegistries", setup)
	}
	// The runtime's env rides ExpandEnv for every later command.
	if got := backend.Created[0].ExpandEnv["UV_PROJECT_ENVIRONMENT"]; got != "$HOME/.runanywhere/venv" {
		t.Errorf("ExpandEnv[UV_PROJECT_ENVIRONMENT] = %q", got)
	}

	// User execs still run under the session policy (zero-grant here:
	// no registries).
	if _, err := Exec(context.Background(), root, "rt", "echo hi", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got := backend.Execs[len(backend.Execs)-1]; got.AllowRegistries {
		t.Errorf("user exec ran with AllowRegistries — provisioning must not widen the session policy")
	}
}

func TestPackagesInstallAtBoot(t *testing.T) {
	spec := Spec{Name: "pkgs", Runtime: "python3", Packages: []string{"requests"}}
	root, backend := startTestDaemon(t, spec)

	// The approved package list installed before ready, with
	// install-phase egress, via the runtime's package manager.
	if len(backend.Execs) != 1 {
		t.Fatalf("Execs = %d, want 1 install step", len(backend.Execs))
	}
	install := backend.Execs[0]
	if !strings.Contains(install.Shell, "pip3 install") || !strings.Contains(install.Shell, "'requests'") || !install.AllowRegistries {
		t.Errorf("install exec = %+v, want pip3 with AllowRegistries", install)
	}

	// Later user execs still run under the session policy (no registries
	// here — the boot-time install did not widen anything).
	if _, err := Exec(context.Background(), root, "pkgs", "echo hi", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got := backend.Execs[len(backend.Execs)-1]; got.AllowRegistries {
		t.Error("user exec ran with AllowRegistries after a boot-time package install")
	}
}

func TestInstallNeedsRegistryGrant(t *testing.T) {
	spec := Spec{Name: "noreg", Runtime: "python3", RepoDir: t.TempDir()}
	root, _ := startTestDaemon(t, spec)

	_, err := Install(context.Background(), root, "noreg", []string{"requests"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "registr") {
		t.Fatalf("Install without --registries must refuse with an actionable error, got %v", err)
	}
}

func TestInstallInRegistrySession(t *testing.T) {
	spec := Spec{Name: "reg", Runtime: "python3", RepoDir: t.TempDir(), AllowRegistries: true}
	root, backend := startTestDaemon(t, spec)

	code, err := Install(context.Background(), root, "reg", []string{"requests"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	got := backend.Execs[len(backend.Execs)-1]
	if !strings.Contains(got.Shell, "pip3 install") || !strings.Contains(got.Shell, "'requests'") {
		t.Errorf("install exec = %+v", got)
	}
}

func TestMaxAgeStopsSession(t *testing.T) {
	spec := Spec{Name: "aged", MaxAgeSeconds: 1, IdleSeconds: -1}
	root, backend := startTestDaemon(t, spec)

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(Dir(root, "aged")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session outlived its max age")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if backend.Closed == 0 {
		t.Error("max-age shutdown did not close the sandbox instance")
	}
}

func TestListAndStaleSessions(t *testing.T) {
	spec := testSpec(t, "live")
	root, _ := startTestDaemon(t, spec)

	// Fake a crashed session: state dir with a dead pid.
	os.MkdirAll(Dir(root, "crashed"), 0o755)
	SaveState(root, &State{Spec: Spec{Name: "crashed", RepoDir: "/x"}, Status: StatusReady, PID: 999999999})

	infos, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 {
		t.Fatalf("List = %d sessions, want 2", len(infos))
	}
	byName := map[string]Info{}
	for _, in := range infos {
		byName[in.State.Spec.Name] = in
	}
	if byName["live"].Live != "running" {
		t.Errorf("live session state = %q, want running", byName["live"].Live)
	}
	if byName["crashed"].Live != "dead" {
		t.Errorf("crashed session state = %q, want dead", byName["crashed"].Live)
	}

	// Stop cleans the stale one up without a daemon to talk to.
	if err := Stop(context.Background(), root, "crashed"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Dir(root, "crashed")); !os.IsNotExist(err) {
		t.Error("stale session dir not removed")
	}
}

func TestResolveSecretsFromEnv(t *testing.T) {
	t.Setenv("RA_TEST_SECRET", "v")
	values, err := ResolveSecrets(nullStore{}, "app", []string{"RA_TEST_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	if values["RA_TEST_SECRET"] != "v" {
		t.Errorf("values = %v", values)
	}
	if _, err := ResolveSecrets(nullStore{}, "app", []string{"RA_TEST_MISSING"}); err == nil {
		t.Error("missing secret did not error")
	}
}

type nullStore struct{}

func (nullStore) Get(app, name string) (string, error) { return "", os.ErrNotExist }
func (nullStore) Set(app, name, value string) error    { return nil }
