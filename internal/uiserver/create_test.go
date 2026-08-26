package uiserver

// M8 tests: composing a new sandbox. What they pin, beyond the round trip:
// the preview's summary is Spec.Render() byte for byte, the apply step
// refuses any digest but the one recomputed from the spec it will boot, a
// name that already exists is refused rather than reused, and neither new
// route dials a daemon.

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"runanywhere/internal/session"
)

// freeOps is fakeOps with no session claiming the name — what the create
// path needs, since a name that resolves is a name that is taken.
func freeOps() *fakeOps { return &fakeOps{infoErr: os.ErrNotExist} }

func TestNewViewOffersThisBinarysVocabulary(t *testing.T) {
	root := shortRoot(t)
	saveSession(t, root, &session.State{Spec: session.Spec{Name: "box-1"}, Status: session.StatusReady, Created: time.Now()})
	s, hp := newTestServerAt(t, root)

	var view newView
	if code := getJSON(t, s, hp, "/api/new", &view); code != http.StatusOK {
		t.Fatalf("code = %d, want 200", code)
	}
	if len(view.Runtimes) == 0 {
		t.Error("no runtimes offered — the form would have nothing to provision")
	}
	// The suggestion must skip the name already on disk, or the first
	// preview a user runs refuses itself.
	if view.SuggestedName != "box-2" {
		t.Errorf("suggested_name = %q, want box-2 (box-1 exists)", view.SuggestedName)
	}
	if view.DefaultIdleSeconds != int(session.DefaultIdle.Seconds()) {
		t.Errorf("default_idle_seconds = %d, want %d", view.DefaultIdleSeconds, int(session.DefaultIdle.Seconds()))
	}
	if view.Source != "disk" {
		t.Errorf("source = %q, want disk", view.Source)
	}
}

// TestCreatePreviewIsVerbatim: the summary the window shows is the bytes
// Spec.Render() produces. A re-worded rendering would be a second source of
// truth for the approval screen — the bug class the digest exists to close.
func TestCreatePreviewIsVerbatim(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	s.ops = freeOps()

	body := `{"spec":{"name":"work","allow_hosts":["API.Example.Com"],"persist":true}}`
	var view planView
	if code := postJSON(t, s, hp, "/api/new/preview", body, &view); code != http.StatusOK {
		t.Fatalf("code = %d, want 200: %s", code, view.Summary)
	}
	// The canonical spelling is what the digest covers, so it is what the
	// summary must show.
	want := session.Spec{Name: "work", AllowHosts: []string{"api.example.com"}, Persist: true}
	if err := want.Validate(); err != nil {
		t.Fatal(err)
	}
	if view.Summary != want.Render() {
		t.Errorf("summary is not Render() verbatim:\n--- got ---\n%s\n--- want ---\n%s", view.Summary, want.Render())
	}
	if view.Digest != want.Digest() {
		t.Errorf("digest = %q, want %q", view.Digest, want.Digest())
	}
	if view.ZeroGrant {
		t.Error("zero_grant = true for a policy with hosts and persistence")
	}
	if !strings.Contains(view.StartCommand, "--approved="+want.Digest()) {
		t.Errorf("start command does not carry the digest it needs: %q", view.StartCommand)
	}
	if view.Source != "disk" {
		t.Errorf("source = %q, want disk", view.Source)
	}
}

func TestCreateRoundTrip(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := freeOps()
	s.ops = fake

	spec := session.Spec{Name: "work", AllowHosts: []string{"api.example.com"}, Runtime: "python3"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	draft, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var plan planView
	if code := postJSON(t, s, hp, "/api/new/preview", `{"spec":`+string(draft)+`}`, &plan); code != http.StatusOK {
		t.Fatalf("preview: code = %d", code)
	}

	var acc jobAccepted
	apply := `{"spec":` + string(draft) + `,"digest":"` + plan.Digest + `"}`
	if code := postJSON(t, s, hp, "/api/new/create", apply, &acc); code != http.StatusAccepted {
		t.Fatalf("create: code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	if job.Verb != "create" {
		t.Errorf("verb = %q, want create", job.Verb)
	}
	// The boot log reaches the browser as transcript lines: a first boot
	// downloads a guest image, and silence for minutes reads as a hang.
	if len(job.Transcript) == 0 || !strings.Contains(job.Transcript[0], "booting work") {
		t.Errorf("transcript = %v, want the boot log", job.Transcript)
	}
	want := "Create work digest=" + spec.Digest() + ` repo="" hosts=[api.example.com] persist=false`
	found := false
	for _, c := range fake.recorded() {
		if c == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("calls = %v\nwant %q", fake.recorded(), want)
	}
}

// TestCreateWithFirstProcess: the create job boots the box, then starts
// the first process in the same go — Create first, StartProcess after,
// autostart nil. A process port the policy does not forward is noted in
// the transcript, and a broken process is refused before anything boots.
func TestCreateWithFirstProcess(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := freeOps()
	s.ops = fake

	spec := session.Spec{Name: "web", Runtime: "python3"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	body := `{"spec":{"name":"web","runtime":"python3"},"digest":"` + spec.Digest() + `",` +
		`"process":{"name":"server","command":"python3 -m http.server 8000","ready_port":8000}}`
	var acc jobAccepted
	if code := postJSON(t, s, hp, "/api/new/create", body, &acc); code != http.StatusAccepted {
		t.Fatalf("create: code = %d, want 202", code)
	}
	job := waitJob(t, s, hp, acc.JobID)
	if job.Error != "" {
		t.Fatalf("job error: %s", job.Error)
	}
	calls := fake.recorded()
	createAt, startAt := -1, -1
	for i, c := range calls {
		if strings.HasPrefix(c, "Create web") {
			createAt = i
		}
		if strings.HasPrefix(c, "StartProcess web server") {
			startAt = i
			if !strings.Contains(c, `cmd="python3 -m http.server 8000" port=8000 auto=nil confirm=false`) {
				t.Fatalf("StartProcess call = %q", c)
			}
		}
	}
	if createAt < 0 || startAt < 0 || startAt < createAt {
		t.Fatalf("calls = %v, want Create then StartProcess", calls)
	}
	// The policy forwards nothing, so the transcript must say the port is
	// out of reach — the fact task 4 exists to surface.
	transcript := strings.Join(job.Transcript, "\n")
	if !strings.Contains(transcript, "starting process server") {
		t.Fatalf("transcript = %v", job.Transcript)
	}
	if !strings.Contains(transcript, "does not forward guest port 8000") {
		t.Fatalf("transcript must note the unforwarded port: %v", job.Transcript)
	}

	// A broken process is refused before anything boots, on the apply step.
	fake2 := freeOps()
	s2, hp2 := newTestServerAt(t, shortRoot(t))
	s2.ops = fake2
	var apiErr apiError
	bad := `{"spec":{"name":"web"},"digest":"x","process":{"name":"Bad Name","command":"x"}}`
	if code := postJSON(t, s2, hp2, "/api/new/create", bad, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("bad process: code = %d, want 400", code)
	}
	for _, c := range fake2.recorded() {
		if strings.HasPrefix(c, "Create") || strings.HasPrefix(c, "StartProcess") {
			t.Fatalf("a refused process reached the seam: %v", fake2.recorded())
		}
	}
}

// TestCreateRefusesADigestItDidNotCompute: the digest is a check, never an
// input to trust. A body whose spec and digest disagree is refused, and
// nothing boots.
func TestCreateRefusesADigestItDidNotCompute(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := freeOps()
	s.ops = fake

	// The digest of a narrow policy, submitted with a wider spec — the
	// shape of "approve this, boot that".
	narrow := session.Spec{Name: "work"}
	if err := narrow.Validate(); err != nil {
		t.Fatal(err)
	}
	body := `{"spec":{"name":"work","allow_hosts":["evil.example.com"],"secret_names":["ANTHROPIC_API_KEY"]},"digest":"` + narrow.Digest() + `"}`
	var apiErr apiError
	if code := postJSON(t, s, hp, "/api/new/create", body, &apiErr); code != http.StatusConflict {
		t.Fatalf("code = %d, want 409", code)
	}
	for _, c := range fake.recorded() {
		if strings.HasPrefix(c, "Create") {
			t.Fatalf("a mismatched digest reached the seam: %v", fake.recorded())
		}
	}
}

// TestCreateRefusesAnExistingName: reusing a name is resume's or update's
// job, each with its own approval story. This route only ever adds a box.
func TestCreateRefusesAnExistingName(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	s, hp := newTestServerAt(t, root)

	spec := session.Spec{Name: "work"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	var apiErr apiError
	body := `{"spec":{"name":"work"},"digest":"` + spec.Digest() + `"}`
	if code := postJSON(t, s, hp, "/api/new/create", body, &apiErr); code != http.StatusConflict {
		t.Fatalf("code = %d, want 409", code)
	}
	if !strings.Contains(apiErr.Error, "already exists") {
		t.Errorf("error = %q, want it to name the collision", apiErr.Error)
	}
	// And the preview refuses identically, so the human never reads a
	// summary for a start that cannot happen.
	if code := postJSON(t, s, hp, "/api/new/preview", `{"spec":{"name":"work"}}`, &apiErr); code != http.StatusConflict {
		t.Errorf("preview code = %d, want 409", code)
	}
}

// TestCreateRefusalsHappenBeforeAnySummary: every input the window cannot
// honour is refused with its own message, on BOTH routes, before anything
// is rendered or booted.
func TestCreateRefusalsHappenBeforeAnySummary(t *testing.T) {
	cases := []struct {
		what string
		spec string
		want string
	}{
		{"a name with a path escape", `{"name":"../../etc"}`, "session name"},
		{"an empty name", `{"name":""}`, "session name"},
		{"a wildcard host", `{"name":"work","allow_hosts":["*.example.com"]}`, "wildcards are not supported"},
		{"an unknown runtime", `{"name":"work","runtime":"cobol"}`, "cobol"},
		{"a github URL as the repo dir", `{"name":"work","repo_dir":"https://github.com/a/b"}`, "does not download"},
		{"a repo dir that does not exist", `{"name":"work","repo_dir":"/no/such/dir/here"}`, "cannot be read"},
		{"a secret name that forges summary lines", `{"name":"work","secret_names":["A\nB"]}`, "environment variable name"},
	}
	for _, tc := range cases {
		t.Run(tc.what, func(t *testing.T) {
			s, hp := newTestServerAt(t, shortRoot(t))
			fake := freeOps()
			s.ops = fake
			for _, path := range []string{"/api/new/preview", "/api/new/create"} {
				var apiErr apiError
				code := postJSON(t, s, hp, path, `{"spec":`+tc.spec+`,"digest":"x"}`, &apiErr)
				if code != http.StatusBadRequest {
					t.Fatalf("%s: code = %d, want 400 (%s)", path, code, apiErr.Error)
				}
				if !strings.Contains(apiErr.Error, tc.want) {
					t.Errorf("%s: error = %q, want it to mention %q", path, apiErr.Error, tc.want)
				}
			}
			for _, c := range fake.recorded() {
				if strings.HasPrefix(c, "Create") {
					t.Fatalf("a refused draft reached the seam: %v", fake.recorded())
				}
			}
		})
	}
}

// TestCreateIsBehindTheCSRFGate: the guard applies to every POST, and this
// is the POST that boots a VM — so it gets its own proof that a blind
// cross-origin request cannot reach it, and that a rejection is the same
// empty 404 as any other.
func TestCreateIsBehindTheCSRFGate(t *testing.T) {
	s, hp := newTestServerAt(t, shortRoot(t))
	fake := freeOps()
	s.ops = fake
	spec := session.Spec{Name: "work"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	body := `{"spec":{"name":"work"},"digest":"` + spec.Digest() + `"}`

	for _, origin := range []string{"https://evil.example", "http://localhost:34567", "null", ""} {
		r := post(s, hp, "/api/new/create", body)
		r.Header.Set("Origin", origin)
		assertRejected(t, do(s, r), "Origin "+origin)
	}
	// A guest port forwarded to localhost lets sandboxed code serve a page
	// in this browser; text/plain is what such a page can POST with no
	// preflight, so it must not be enough to boot a box.
	r := post(s, hp, "/api/new/create", body)
	r.Header.Set("Content-Type", "text/plain")
	assertRejected(t, do(s, r), "Content-Type text/plain")

	for _, c := range fake.recorded() {
		if strings.HasPrefix(c, "Create") {
			t.Fatalf("a rejected request reached the seam: %v", fake.recorded())
		}
	}
}

// TestCreateRoutesNeverDial: composing a policy is disk work. A live
// listener sits where a daemon's socket would be; neither the vocabulary
// route nor the preview may connect to it.
func TestCreateRoutesNeverDial(t *testing.T) {
	root := shortRoot(t)
	runningSession(t, root, "work")
	ln, err := net.Listen("unix", session.SocketPath(root, "work"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dials atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()

	s, hp := newTestServerAt(t, root)
	for i := 0; i < 20; i++ {
		do(s, get(s, hp, "/api/new"))
		do(s, post(s, hp, "/api/new/preview", `{"spec":{"name":"fresh","allow_hosts":["example.com"]}}`))
	}
	time.Sleep(50 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("the composer routes dialed a daemon %d time(s) — composing a policy boots nothing", n)
	}
}
