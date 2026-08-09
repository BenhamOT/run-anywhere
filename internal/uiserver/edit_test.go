package uiserver

// M4 tests: the edit → preview → update flow against real state on disk
// and a real daemon (the update itself, via session.Update).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"runanywhere/internal/session"
)

func editFixture(t *testing.T) (string, session.Spec) {
	t.Helper()
	root := shortRoot(t)
	spec := session.Spec{
		Name:       "box",
		AllowHosts: []string{"api.anthropic.com", "example.com"},
		Persist:    true,
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	saveSession(t, root, &session.State{Spec: spec, Status: session.StatusStopped, Created: time.Now()})
	return root, spec
}

func TestEditViewCarriesSpecAndVocabularies(t *testing.T) {
	root, spec := editFixture(t)
	s, hp := newTestServerAt(t, root)

	var view editView
	if code := getJSON(t, s, hp, "/api/sessions/box/edit", &view); code != http.StatusOK {
		t.Fatalf("edit: %d", code)
	}
	if view.Spec.Name != "box" || len(view.Spec.AllowHosts) != 2 {
		t.Errorf("spec = %+v", view.Spec)
	}
	if view.Digest != spec.Digest() {
		t.Errorf("digest = %s, want %s", view.Digest, spec.Digest())
	}
	if len(view.Runtimes) == 0 || len(view.Capabilities) == 0 || len(view.Managers) == 0 {
		t.Errorf("vocabularies incomplete: %+v", view)
	}
	if !view.PersistLocked || view.PersistReason == "" {
		t.Error("a persistent box's edit view must lock the persist control, with a reason")
	}
}

func specBody(t *testing.T, spec session.Spec) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"spec": spec})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPreviewShowsDiffAndDigest: preview computes the transition — diff,
// widening verdict, verbatim summary, digest — and boots nothing.
func TestPreviewShowsDiffAndDigest(t *testing.T) {
	root, prev := editFixture(t)
	s, hp := newTestServerAt(t, root)

	next := prev
	next.AllowHosts = []string{"api.anthropic.com"} // drop one host: narrowing
	var view previewView
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", specBody(t, next), &view); code != http.StatusOK {
		t.Fatalf("preview: %d", code)
	}
	if len(view.Changes) != 1 {
		t.Fatalf("changes = %+v", view.Changes)
	}
	if view.Widens {
		t.Error("dropping a host must not read as widening")
	}
	// Canonical check against the session layer itself.
	nextCanon := next
	if err := nextCanon.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := nextCanon.UpdateDigest(prev); view.UpdateDigest != want {
		t.Errorf("update digest = %s, want %s", view.UpdateDigest, want)
	}
	if want := nextCanon.RenderUpdate(prev, nil); view.Summary != want {
		t.Errorf("summary is not RenderUpdate verbatim:\n--- got ---\n%s\n--- want ---\n%s", view.Summary, want)
	}

	// And a widening edit reads as one.
	wider := prev
	wider.AllowHosts = []string{"api.anthropic.com", "example.com", "evil.example"}
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", specBody(t, wider), &view); code != http.StatusOK {
		t.Fatalf("preview wider: %d", code)
	}
	if !view.Widens {
		t.Error("adding a host must read as widening")
	}
}

// TestPreviewRefusesBeforeRendering: the two refusals a summary must never
// be rendered for — an un-enforceable wildcard, and dropping persistence.
func TestPreviewRefusesBeforeRendering(t *testing.T) {
	root, prev := editFixture(t)
	s, hp := newTestServerAt(t, root)

	wild := prev
	wild.AllowHosts = []string{"*.example.com"}
	var apiErr apiError
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", specBody(t, wild), &apiErr); code != http.StatusBadRequest {
		t.Fatalf("wildcard: %d, want 400", code)
	}
	if !strings.Contains(apiErr.Error, "wildcard") {
		t.Errorf("error = %q", apiErr.Error)
	}

	dropped := prev
	dropped.Persist = false
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", specBody(t, dropped), &apiErr); code != http.StatusBadRequest {
		t.Fatalf("drop persist: %d, want 400", code)
	}
	if !strings.Contains(apiErr.Error, "destroy") {
		t.Errorf("the refusal must name the command that IS allowed to delete the disk: %q", apiErr.Error)
	}

	renamed := prev
	renamed.Name = "other"
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", specBody(t, renamed), &apiErr); code != http.StatusBadRequest {
		t.Fatalf("rename: %d, want 400", code)
	}
}

// TestUpdateRecomputesDigest: the digest is a check, never an input to
// trust — a submitted digest that does not match the recomputed transition
// is refused with no action.
func TestUpdateRecomputesDigest(t *testing.T) {
	root, prev := editFixture(t)
	s, hp := newTestServerAt(t, root)
	fake := &fakeOps{info: session.Info{State: session.State{Spec: prev, Status: session.StatusStopped}, Live: "stopped"}}
	s.ops = fake

	next := prev
	next.AllowHosts = []string{"api.anthropic.com"}
	body := fmt.Sprintf(`{"spec":%s,"update_digest":"sha256:forged","confirm_name":"box"}`,
		specJSON(t, next))
	var apiErr apiError
	if code := postJSON(t, s, hp, "/api/sessions/box/update", body, &apiErr); code != http.StatusConflict {
		t.Fatalf("forged digest: %d, want 409", code)
	}
	for _, call := range fake.recorded() {
		if strings.HasPrefix(call, "Update") {
			t.Fatal("a forged digest reached session.Update")
		}
	}

	// Wrong confirm name refuses before anything else.
	nextCanon := next
	if err := nextCanon.Validate(); err != nil {
		t.Fatal(err)
	}
	body = fmt.Sprintf(`{"spec":%s,"update_digest":%q,"confirm_name":"nope"}`,
		specJSON(t, next), nextCanon.UpdateDigest(prev))
	if code := postJSON(t, s, hp, "/api/sessions/box/update", body, &apiErr); code != http.StatusBadRequest {
		t.Fatalf("wrong confirm: %d, want 400", code)
	}
}

// TestPreviewNormalizesEmptyCollections: a draft that spells "no packages"
// as `[]` must digest identically to one that omits the field — the digest
// is JSON, `[]` is not `null`, and a persistent box updated under an
// empty-slice digest would refuse its own resume after a state.json round
// trip (omitempty drops the field).
func TestPreviewNormalizesEmptyCollections(t *testing.T) {
	root, prev := editFixture(t)
	s, hp := newTestServerAt(t, root)

	body := `{"spec":{"name":"box","allow_hosts":["api.anthropic.com"],"persist":true,` +
		`"packages":[],"capabilities":[],"forward_ports":[],"secret_names":[],"set_env":{}}}`
	var view previewView
	if code := postJSON(t, s, hp, "/api/sessions/box/preview", body, &view); code != http.StatusOK {
		t.Fatalf("preview: %d", code)
	}
	canonical := session.Spec{Name: "box", AllowHosts: []string{"api.anthropic.com"}, Persist: true}
	if err := canonical.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := canonical.UpdateDigest(prev); view.UpdateDigest != want {
		t.Errorf("empty collections changed the digest: got %s, want %s", view.UpdateDigest, want)
	}
}

func specJSON(t *testing.T, spec session.Spec) string {
	t.Helper()
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestUpdateAgainstRealDaemon: the whole flow against a live box — preview
// the change, apply it with the previewed digest, and watch the box come
// back under the new policy with its digest re-bound.
func TestUpdateAgainstRealDaemon(t *testing.T) {
	root := shortRoot(t)
	spec := session.Spec{Name: "editable", AllowHosts: []string{"example.com"}}
	startRealDaemon(t, root, spec)
	s, hp := newTestServerAt(t, root)

	next := spec
	next.AllowHosts = []string{"example.com", "api.github.com"}
	var preview previewView
	if code := postJSON(t, s, hp, "/api/sessions/editable/preview", specBody(t, next), &preview); code != http.StatusOK {
		t.Fatalf("preview: %d", code)
	}
	if !preview.Widens {
		t.Error("adding a host should widen")
	}

	// Apply. session.Update stops the running daemon, then relaunches via
	// `runanywhere sandbox-daemon` — an exec of the real binary, which a
	// test process cannot be. The meaningful assertions here are the halves
	// that run before the spawn: the digest gate accepted the previewed
	// transition (202, not 409), and the update actually took the box down
	// to re-bind it (the stop-for-update). session/update_test.go covers
	// the full re-bind against the fake backend.
	body := fmt.Sprintf(`{"spec":%s,"update_digest":%q,"confirm_name":"editable"}`,
		specJSON(t, next), preview.UpdateDigest)
	var accepted jobAccepted
	if code := postJSON(t, s, hp, "/api/sessions/editable/update", body, &accepted); code != http.StatusAccepted {
		t.Fatalf("update: %d", code)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := session.LoadState(root, "editable")
		if err == nil && !st.Alive(root) {
			break // the update stopped the daemon to apply the new policy
		}
		if time.Now().After(deadline) {
			t.Fatal("update never stopped the box to re-bind it")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
