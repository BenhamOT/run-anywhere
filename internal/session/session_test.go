package session

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/sandbox"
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
		{Name: "g", Capabilities: []string{"email-gmail"}},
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
	if renamed.Digest() != base {
		t.Error("digest should not cover the name or the timeouts — they grant no capability")
	}

	// The runtime stays excluded when it selects nothing a human approved:
	// no packages to resolve, no registries to reach.
	plain := Spec{Name: "p", RepoDir: t.TempDir()}
	plainBase := plain.Digest()
	plain.Runtime = "python3"
	if plain.Digest() != plainBase {
		t.Error("digest covered the runtime on a spec that grants neither packages nor registries")
	}

	// But once registry egress is granted, the runtime chooses WHICH
	// registries are reachable — pypi for pip, npmjs for npm. That is a
	// different network grant under the same approval, so it must change
	// the digest, for the same reason the package manager does.
	pipReg := Spec{Name: "r", RepoDir: t.TempDir(), Runtime: "python3", AllowRegistries: true}
	npmReg := pipReg
	npmReg.Runtime = "node"
	if pipReg.Digest() == npmReg.Digest() {
		t.Error("digest ignored the runtime on a registries session — pip and npm reach different hosts")
	}
	// And the expansion itself rides the digest, not just the flag: editing
	// what a registry grant reaches must force re-approval.
	if len(pipReg.RegistryHosts()) == 0 {
		t.Fatal("a pip session with registries should expand to registry hosts")
	}

	// Capabilities are a grant: naming one, and swapping which one, must
	// change the digest so approval binds to the exact scoped egress + secrets.
	withCap := s
	withCap.Capabilities = []string{"email-gmail"}
	if withCap.Digest() == base {
		t.Error("digest ignored a capability — capabilities are a grant")
	}
	twoCaps := s
	twoCaps.Capabilities = []string{"email-gmail", "llm-anthropic"}
	if twoCaps.Digest() == withCap.Digest() {
		t.Error("digest ignored an added capability")
	}
}

func TestCapabilityGrantsRenderAndEffective(t *testing.T) {
	s := Spec{
		Name:         "email-agent",
		Runtime:      "python3",
		Capabilities: []string{"email-gmail", "llm-anthropic"},
		AllowHosts:   []string{"api.anthropic.com"}, // duplicates llm-anthropic's host
		SecretNames:  []string{"EXTRA_TOKEN"},
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if s.ZeroGrant() {
		t.Error("a spec with capabilities must never be zero-grant")
	}

	// Effective egress is the union of explicit + capability hosts, deduped.
	hosts := s.EffectiveHosts()
	seen := map[string]int{}
	for _, h := range hosts {
		seen[h]++
	}
	if seen["api.anthropic.com"] != 1 {
		t.Errorf("EffectiveHosts did not dedupe the shared host: %v", hosts)
	}
	for _, want := range []string{"gmail.googleapis.com", "api.anthropic.com"} {
		if seen[want] == 0 {
			t.Errorf("EffectiveHosts missing %q: %v", want, hosts)
		}
	}
	// Effective secrets fold in the capabilities' credentials.
	secretSet := map[string]bool{}
	for _, n := range s.EffectiveSecretNames() {
		secretSet[n] = true
	}
	for _, want := range []string{"GMAIL_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "EXTRA_TOKEN"} {
		if !secretSet[want] {
			t.Errorf("EffectiveSecretNames missing %q: %v", want, s.EffectiveSecretNames())
		}
	}

	// The approval screen names the capability, its promise, its secret, and
	// shows the concrete hosts the firewall will enforce.
	out := s.Render()
	for _, want := range []string{"Capabilities", "email-gmail", "Read Gmail", "never sends", "GMAIL_OAUTH_TOKEN", "gmail.googleapis.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("Render() missing %q:\n%s", want, out)
		}
	}
}

// The digest must pin what a capability grants, not how the agent spelled it.
// Case, ordering, and a repeated name all describe the same policy and the
// same EffectiveHosts, so they must all approve under one digest — otherwise a
// human is asked to re-approve a session that changed in no way, which is how
// digest mismatches stop meaning anything.
func TestCapabilitySpellingDoesNotChangeDigest(t *testing.T) {
	canonical := Spec{Name: "c", Capabilities: []string{"email-gmail", "llm-anthropic"}}
	if err := canonical.Validate(); err != nil {
		t.Fatal(err)
	}
	want := canonical.Digest()

	for _, caps := range [][]string{
		{"llm-anthropic", "email-gmail"},
		{"EMAIL-GMAIL", "Llm-Anthropic"},
		{"email-gmail", "llm-anthropic", "email-gmail"},
	} {
		s := Spec{Name: "c", Capabilities: caps}
		if err := s.Validate(); err != nil {
			t.Fatalf("Validate(%v): %v", caps, err)
		}
		if got := s.Digest(); got != want {
			t.Errorf("Digest(%v) = %s, want %s — spelling changed the digest", caps, got, want)
		}
		// Validate canonicalises in place, so Render and the preflight flag
		// list show the same thing the digest covers.
		if !reflect.DeepEqual(s.Capabilities, canonical.Capabilities) {
			t.Errorf("Validate(%v) left Capabilities = %v, want %v", caps, s.Capabilities, canonical.Capabilities)
		}
	}

	// Digest canonicalises independently of Validate, so a spec built in
	// code cannot disagree with the one a human approved.
	unvalidated := Spec{Name: "c", Capabilities: []string{"LLM-ANTHROPIC", "email-gmail"}}
	if got := unvalidated.Digest(); got != want {
		t.Errorf("unvalidated Digest = %s, want %s", got, want)
	}

	// Distinct grants must still be distinct.
	one := Spec{Name: "c", Capabilities: []string{"email-gmail"}}
	if err := one.Validate(); err != nil {
		t.Fatal(err)
	}
	if one.Digest() == want {
		t.Error("dropping a capability did not change the digest")
	}
}

// TestCapabilityExpandsEgress proves the wiring end-to-end: a session granted
// a capability boots a backend instance whose enforced allowlist contains the
// capability's hosts (via sandboxSpec → EffectiveHosts).
func TestCapabilityExpandsEgress(t *testing.T) {
	spec := Spec{Name: "email-agent", Runtime: "python3", Capabilities: []string{"email-gmail"}}
	root, backend := startTestDaemon(t, spec)

	if _, err := Exec(context.Background(), root, "email-agent", "true", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if len(backend.Created) != 1 {
		t.Fatalf("Created = %d, want 1", len(backend.Created))
	}
	got := map[string]bool{}
	for _, h := range backend.Created[0].Network.AllowHosts {
		got[h] = true
	}
	for _, want := range []string{"gmail.googleapis.com", "oauth2.googleapis.com"} {
		if !got[want] {
			t.Errorf("capability host %q not in the enforced allowlist %v", want, backend.Created[0].Network.AllowHosts)
		}
	}
}

func TestSpecRenderShowsPolicy(t *testing.T) {
	s := testSpec(t, "work")
	s.SecretNames = []string{"ANTHROPIC_API_KEY"}
	s.ForwardPorts = []int{8000}
	s.Runtime = "python3"
	s.Packages = []string{"requests", "numpy"}
	out := s.Render()
	for _, want := range []string{"api.anthropic.com", "ANTHROPIC_API_KEY", "8000", s.RepoDir, "requests, numpy", "pip"} {
		if !strings.Contains(out, want) {
			t.Errorf("Render() missing %q:\n%s", want, out)
		}
	}
}

// Registry access used to switch the egress firewall off for the whole
// session, so the summary had to admit the allowlist was inert. Now it
// expands to a named set of hosts, and both facts must be on the screen:
// the allowlist still binds, and the registries are a separate, listed
// grant. This is the assertion that keeps the screen honest in both
// directions — it fails if the wording regresses to the old claim, and it
// fails if a future change stops showing what registries actually reach.
func TestRegistriesRenderAsScopedHosts(t *testing.T) {
	s := testSpec(t, "work")
	s.Runtime = "python3"
	out := s.Render()

	for _, want := range []string{
		"api.anthropic.com — everything else denied",
		"pypi.org",
		"files.pythonhosted.org",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Render() missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"ALL egress", "adds nothing", "NOT enforced", "registries only"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("Render() still claims %q — registry egress is scoped now:\n%s", forbidden, out)
		}
	}
}

// A runtime with no package manager gains no hosts from --registries. The
// screen must say that rather than imply an unnamed grant.
func TestRegistriesWithoutPackageManagerGrantNothing(t *testing.T) {
	s := Spec{Name: "sh", Runtime: "bash", AllowRegistries: true}
	if got := s.RegistryHosts(); len(got) != 0 {
		t.Errorf("RegistryHosts() = %v, want none for a runtime with no package manager", got)
	}
	if out := s.Render(); !strings.Contains(out, "no package manager") {
		t.Errorf("Render() should say the grant adds no network access:\n%s", out)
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
	if got := backend.Execs[0]; got.Shell != "echo hi" || got.Phase != sandbox.PhaseRun {
		t.Errorf("exec = %+v, want shell 'echo hi' in the run phase", got)
	}
	if !created.Network.AllowRegistries {
		t.Error("Network.AllowRegistries did not reach the backend")
	}
}

// The backend must receive the registry grant already expanded. If it had to
// map a runtime to its registries itself, that mapping would live outside the
// approved spec — which is exactly how a backend ends up widening a policy.
func TestRegistryExpansionReachesBackend(t *testing.T) {
	spec := Spec{Name: "reghosts", Runtime: "python3", RepoDir: t.TempDir(), AllowRegistries: true}
	_, backend := startTestDaemon(t, spec)

	net := backend.Created[0].Network
	if !net.AllowRegistries {
		t.Fatal("Network.AllowRegistries did not reach the backend")
	}
	if len(net.RegistryHosts) == 0 {
		t.Fatal("Network.RegistryHosts is empty — the backend would have to invent the registry list")
	}
	// The provision phase adds the toolchain's own hosts on top; the run
	// phase must not inherit them.
	provision, err := net.EgressFor(sandbox.PhaseProvision)
	if err != nil {
		t.Fatal(err)
	}
	run, err := net.EgressFor(sandbox.PhaseRun)
	if err != nil {
		t.Fatal(err)
	}
	if !provision.Allow("archive.ubuntu.com") {
		t.Error("provision phase cannot reach the apt mirror it provisions from")
	}
	if run.Allow("archive.ubuntu.com") {
		t.Error("run phase inherited a provisioning host — user code must not get the toolchain's egress")
	}
	if !run.Allow("pypi.org") {
		t.Error("an approved registries session cannot reach pypi in the run phase")
	}
	if run.Allow("www.google.com") {
		t.Error("registry egress must not mean open egress")
	}
}

// The inverse: without the registry grant, the run phase is confined to the
// session allowlist even though the same spec provisioned a runtime.
func TestWithoutRegistryGrantRunPhaseIsAllowlistOnly(t *testing.T) {
	spec := Spec{Name: "noreghosts", Runtime: "python3", RepoDir: t.TempDir(), AllowHosts: []string{"api.anthropic.com"}}
	_, backend := startTestDaemon(t, spec)

	run, err := backend.Created[0].Network.EgressFor(sandbox.PhaseRun)
	if err != nil {
		t.Fatal(err)
	}
	if !run.Allow("api.anthropic.com") {
		t.Error("run phase lost the approved allowlist")
	}
	for _, denied := range []string{"pypi.org", "archive.ubuntu.com", "www.google.com"} {
		if run.Allow(denied) {
			t.Errorf("run phase reached %q without a registry grant", denied)
		}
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
	if !strings.Contains(setup.Shell, "astral.sh/uv") || setup.Phase != sandbox.PhaseProvision {
		t.Errorf("provisioning exec = %+v, want the uv installer in the provision phase", setup)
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
	if got := backend.Execs[len(backend.Execs)-1]; got.Phase != sandbox.PhaseRun {
		t.Errorf("user exec ran in the %s phase — provisioning must not widen the session policy", got.Phase)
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
	if !strings.Contains(install.Shell, "pip3 install") || !strings.Contains(install.Shell, "'requests'") || install.Phase != sandbox.PhaseProvision {
		t.Errorf("install exec = %+v, want pip3 in the provision phase", install)
	}

	// Later user execs still run under the session policy (no registries
	// here — the boot-time install did not widen anything).
	if _, err := Exec(context.Background(), root, "pkgs", "echo hi", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got := backend.Execs[len(backend.Execs)-1]; got.Phase != sandbox.PhaseRun {
		t.Error("user exec left the run phase after a boot-time package install")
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
