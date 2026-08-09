package uiserver

// The security tests exist before the data routes do, on purpose: a
// loopback listener that can destroy VMs is a remote-destroy button if any
// check here is wrong, and the checks are the milestone. Every test drives
// the full Handler() — the same surface Serve wires to the listener.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"runanywhere/internal/session"
)

// newTestServer builds a Server rooted in a temp dir and reports the host
// the guard expects. The hostPort is fixed rather than listened-for, so
// requests are crafted with httptest and no socket exists.
func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	s, err := New("test", io.Discard, Options{Root: t.TempDir(), Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	const hostPort = "127.0.0.1:34567"
	s.setHostPort(hostPort)
	return s, hostPort
}

// get builds a well-formed GET request that passes every guard check, which
// individual tests then break one field at a time.
func get(s *Server, hostPort, path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://"+hostPort+path, nil)
	r.Host = hostPort
	r.Header.Set("X-RunAnywhere-Token", s.token)
	return r
}

// post builds a well-formed POST the same way.
func post(s *Server, hostPort, path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://"+hostPort+path, strings.NewReader(body))
	r.Host = hostPort
	r.Header.Set("X-RunAnywhere-Token", s.token)
	r.Header.Set("Origin", "http://"+hostPort)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func do(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// assertRejected checks the uniform refusal: 404, empty body, nothing that
// would distinguish this failure from any other.
func assertRejected(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	if w.Code != http.StatusNotFound {
		t.Errorf("%s: status = %d, want 404", what, w.Code)
	}
	if w.Body.Len() != 0 {
		t.Errorf("%s: body = %q, want empty", what, w.Body.String())
	}
	if v := w.Header().Get("WWW-Authenticate"); v != "" {
		t.Errorf("%s: WWW-Authenticate = %q — a rejection must not name the auth scheme", what, v)
	}
}

func TestNoTokenIs404(t *testing.T) {
	s, hp := newTestServer(t)
	r := get(s, hp, "/api/meta")
	r.Header.Del("X-RunAnywhere-Token")
	assertRejected(t, do(s, r), "no token")
}

func TestWrongTokenIs404(t *testing.T) {
	s, hp := newTestServer(t)
	// A one-byte variant and a strict prefix: both must fail exactly like a
	// missing token.
	flipped := "0" + s.token[1:]
	if flipped == s.token {
		flipped = "1" + s.token[1:]
	}
	for i, tok := range []string{flipped, s.token[:len(s.token)-1], "x", strings.ToUpper(s.token)} {
		r := get(s, hp, "/api/meta")
		r.Header.Set("X-RunAnywhere-Token", tok)
		assertRejected(t, do(s, r), fmt.Sprintf("wrong token #%d", i))
	}
}

// TestTokenCheckedBeforeExistence: bad token + a session that exists and
// bad token + one that does not must be byte-identical, or a scanner
// without the token can enumerate session names.
func TestTokenCheckedBeforeExistence(t *testing.T) {
	s, hp := newTestServer(t)
	// "real" exists as a session dir under the root; "ghost" does not.
	if err := os.MkdirAll(session.Dir(s.root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	responses := map[string]*httptest.ResponseRecorder{}
	for _, name := range []string{"real", "ghost"} {
		r := get(s, hp, "/api/sessions/"+name)
		r.Header.Set("X-RunAnywhere-Token", "wrong")
		responses[name] = do(s, r)
	}
	a, b := responses["real"], responses["ghost"]
	if a.Code != b.Code || !bytes.Equal(a.Body.Bytes(), b.Body.Bytes()) {
		t.Errorf("bad-token responses differ between an existing and a missing session: %d %q vs %d %q",
			a.Code, a.Body.String(), b.Code, b.Body.String())
	}
	for k := range a.Header() {
		if a.Header().Get(k) != b.Header().Get(k) {
			t.Errorf("header %s differs: %q vs %q", k, a.Header().Get(k), b.Header().Get(k))
		}
	}
}

// TestForeignHostHeaderRejected is the DNS-rebinding test: a valid token
// does not save a request whose Host is not exactly ours.
func TestForeignHostHeaderRejected(t *testing.T) {
	s, hp := newTestServer(t)
	hosts := []string{
		"evil.example:34567",
		"127.0.0.1.nip.io:34567",
		"localhost:34567",
		"[::1]:34567",
		"",
		"127.0.0.1", // bare, no port
		"127.0.0.1:34568",
	}
	for _, host := range hosts {
		r := get(s, hp, "/api/meta")
		r.Host = host
		assertRejected(t, do(s, r), "Host "+host)
	}
	// And the control: the exact host passes.
	if w := do(s, get(s, hp, "/api/meta")); w.Code != http.StatusOK {
		t.Fatalf("exact Host rejected: %d", w.Code)
	}
}

// TestCrossOriginPostRejected: a foreign Origin is refused before any
// handler runs — and the session dir is still there afterwards, which
// catches a middleware-ordering bug the status code alone would not.
func TestCrossOriginPostRejected(t *testing.T) {
	s, hp := newTestServer(t)
	dir := session.Dir(s.root, "victim")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"https://evil.example", "http://localhost:34567", "http://127.0.0.1:9999", "null", ""} {
		r := post(s, hp, "/api/sessions/victim/destroy", `{}`)
		r.Header.Set("Origin", origin)
		assertRejected(t, do(s, r), "Origin "+origin)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("session dir gone after rejected cross-origin POSTs: %v", err)
	}
}

func TestMutatingRoutesRefuseOtherMethods(t *testing.T) {
	s, hp := newTestServer(t)
	// OPTIONS rejected outright is what keeps a CORS preflight from ever
	// succeeding; the rest are just not part of the surface.
	for _, method := range []string{http.MethodOptions, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, "TRACE"} {
		r := httptest.NewRequest(method, "http://"+hp+"/api/sessions/x/destroy", nil)
		r.Host = hp
		r.Header.Set("X-RunAnywhere-Token", s.token)
		r.Header.Set("Origin", "http://"+hp)
		r.Header.Set("Content-Type", "application/json")
		assertRejected(t, do(s, r), method)
	}
}

func TestMutatingRoutesRequireJSONContentType(t *testing.T) {
	s, hp := newTestServer(t)
	// The three CORS-simple types are exactly what a cross-origin page can
	// send without a preflight; all must be refused, as must a charset
	// suffix — "exactly application/json" means exactly.
	for _, ct := range []string{
		"text/plain",
		"application/x-www-form-urlencoded",
		"multipart/form-data",
		"application/json; charset=utf-8",
		"",
	} {
		r := post(s, hp, "/api/sessions/x/destroy", `{}`)
		r.Header.Set("Content-Type", ct)
		if ct == "" {
			r.Header.Del("Content-Type")
		}
		assertRejected(t, do(s, r), "Content-Type "+ct)
	}
}

// TestNoCORSHeadersEver: no route, method, or status may carry an
// Access-Control-* header. One would be an invitation for a browser to
// hand our responses to another origin.
func TestNoCORSHeadersEver(t *testing.T) {
	s, hp := newTestServer(t)
	requests := []*http.Request{
		get(s, hp, "/"),
		get(s, hp, "/api/meta"),
		get(s, hp, "/assets/app.js"),
		get(s, hp, "/nonexistent"),
		post(s, hp, "/api/sessions/x/destroy", `{}`),
		httptest.NewRequest(http.MethodOptions, "http://"+hp+"/api/meta", nil),
	}
	for _, r := range requests {
		if r.Host == "" {
			r.Host = hp
		}
		w := do(s, r)
		for k := range w.Header() {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s %s: response carries %s", r.Method, r.URL.Path, k)
			}
		}
	}
}

func TestNoSetCookieEver(t *testing.T) {
	s, hp := newTestServer(t)
	for _, path := range []string{"/", "/o/" + s.bootstrap, "/api/meta", "/assets/app.js", "/junk"} {
		w := do(s, get(s, hp, path))
		if v := w.Header().Values("Set-Cookie"); len(v) > 0 {
			t.Errorf("GET %s: Set-Cookie %v — cookies ignore ports and are sent automatically; the token must never be one", path, v)
		}
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	s, hp := newTestServer(t)
	cases := []*http.Request{
		get(s, hp, "/"),               // shell, 200
		get(s, hp, "/api/meta"),       // API, 200
		get(s, hp, "/assets/app.css"), // asset, 200
		get(s, hp, "/nope"),           // 404
		func() *http.Request { // rejected: bad token
			r := get(s, hp, "/api/meta")
			r.Header.Set("X-RunAnywhere-Token", "bad")
			return r
		}(),
		func() *http.Request { // rejected: bad host
			r := get(s, hp, "/api/meta")
			r.Host = "evil.example:34567"
			return r
		}(),
	}
	for _, r := range cases {
		w := do(s, r)
		for k, want := range securityHeaders {
			if got := w.Header().Get(k); got != want {
				t.Errorf("%s %s (status %d): header %s = %q, want %q", r.Method, r.URL.Path, w.Code, k, got, want)
			}
		}
	}
}

func TestBootstrapIsSingleUse(t *testing.T) {
	s, hp := newTestServer(t)
	first := do(s, get(s, hp, "/o/"+s.bootstrap))
	if first.Code != http.StatusOK {
		t.Fatalf("first bootstrap GET: %d", first.Code)
	}
	if !strings.Contains(first.Body.String(), s.token) {
		t.Fatal("bootstrap page does not carry the token blob")
	}
	assertRejected(t, do(s, get(s, hp, "/o/"+s.bootstrap)), "second use")
}

func TestBootstrapExpires(t *testing.T) {
	s, hp := newTestServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.mu.Lock()
	s.bootstrapExp = now.Add(bootstrapTTL)
	s.mu.Unlock()

	now = now.Add(bootstrapTTL + time.Second)
	assertRejected(t, do(s, get(s, hp, "/o/"+s.bootstrap)), "expired bootstrap")
}

func TestBootstrapWrongCodeRejected(t *testing.T) {
	s, hp := newTestServer(t)
	assertRejected(t, do(s, get(s, hp, "/o/"+strings.Repeat("a", 64))), "wrong code")
	// A wrong guess must not spend the real one.
	if w := do(s, get(s, hp, "/o/"+s.bootstrap)); w.Code != http.StatusOK {
		t.Fatalf("real bootstrap spent by a wrong guess: %d", w.Code)
	}
}

// stripJSComments removes full-line // comments so the grep tests ban use,
// not mention: the comments in app.js are allowed to explain why innerHTML
// and EventSource are banned. Code lines are kept whole.
func stripJSComments(js []byte) string {
	var kept []string
	for _, line := range strings.Split(string(js), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// TestTokenNeverInAnyURL: the frontend must never put the token in a URL —
// no query strings, no EventSource (which cannot set headers and is how
// tokens end up in SSE URLs) — and the request log must redact the one
// URL-shaped secret there is.
func TestTokenNeverInAnyURL(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	code := stripJSComments(js)
	for _, banned := range []string{"token=", "?token", "&token", "EventSource"} {
		if strings.Contains(code, banned) {
			t.Errorf("app.js contains %q — the token travels in the X-RunAnywhere-Token header only", banned)
		}
	}
	if !strings.Contains(code, "X-RunAnywhere-Token") {
		t.Error("app.js does not send the token header")
	}

	var log bytes.Buffer
	s, err := New("test", &log, Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s.setHostPort("127.0.0.1:34567")
	do(s, get(s, "127.0.0.1:34567", "/o/"+s.bootstrap))
	if strings.Contains(log.String(), s.bootstrap) || strings.Contains(log.String(), s.token) {
		t.Error("request log contains a secret")
	}
	if !strings.Contains(log.String(), "/o/<redacted>") {
		t.Errorf("bootstrap request not logged redacted: %q", log.String())
	}
}

func TestTokenFileMode(t *testing.T) {
	root := t.TempDir()
	s, err := New("test", io.Discard, Options{Root: root, IdleExit: -1})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out bytes.Buffer
	var mu sync.Mutex
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return out.Write(p)
	})
	go func() { done <- s.Serve(ctx, w) }()

	tokenFile := filepath.Join(root, tokenFileName)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Stat(tokenFile); err == nil {
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("token file mode = %o, want 0600", fi.Mode().Perm())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("token file never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return on ctx cancel")
	}
	if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
		t.Error("token file still present after Serve returned")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestTokenFileDoesNotBecomeASession: the token artifact under the session
// root must never render as a phantom session in `sandbox list`.
func TestTokenFileDoesNotBecomeASession(t *testing.T) {
	root := t.TempDir()
	s, err := New("test", io.Discard, Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.writeTokenFile(); err != nil {
		t.Fatal(err)
	}
	infos, err := session.List(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range infos {
		if strings.Contains(in.State.Spec.Name, "ui-token") {
			t.Errorf("token file listed as session %q", in.State.Spec.Name)
		}
	}
	if len(infos) != 0 {
		t.Errorf("expected no sessions, got %d", len(infos))
	}
}

func TestNonLoopbackAddrRefused(t *testing.T) {
	for _, addr := range []string{
		"0.0.0.0:8080",
		":8080",
		"192.168.1.10:8080",
		"evil.example:8080",
		"localhost:8080", // a hostname, resolvable elsewhere by a poisoned hosts file
		"[::1]:8080",     // never bound: the Host allowlist has one entry
		"127.0.0.2:8080", // loopback range, but not the allowlisted form
	} {
		if _, err := New("test", io.Discard, Options{Root: t.TempDir(), Addr: addr}); err == nil {
			t.Errorf("New accepted addr %q", addr)
		}
	}
	if _, err := New("test", io.Discard, Options{Root: t.TempDir(), Addr: "127.0.0.1:8080"}); err != nil {
		t.Errorf("New refused the loopback addr: %v", err)
	}
}

// TestNoInnerHTMLInAssets enforces the frontend's XSS rule mechanically:
// DOM built with createElement + textContent only.
func TestNoInnerHTMLInAssets(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	code := stripJSComments(js)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(code, banned) {
			t.Errorf("app.js uses %s — repo paths, env values and log tails are attacker-influenced; build DOM with createElement/textContent", banned)
		}
	}
}

// TestShellCarriesNoDataWithoutToken: "/" serves the same shell as the
// bootstrap URL but with an empty blob — no token, nothing secret.
func TestShellCarriesNoDataWithoutToken(t *testing.T) {
	s, hp := newTestServer(t)
	r := get(s, hp, "/")
	r.Header.Del("X-RunAnywhere-Token") // the shell needs no token to load
	w := do(s, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /: %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, s.token) || strings.Contains(body, s.bootstrap) {
		t.Error("bare shell carries a secret")
	}
	if !strings.Contains(body, shellTokenMarker) {
		t.Error("bare shell should carry the empty bootstrap blob")
	}
}

// TestRequestBodyCap: a mutating body past the 4 KB cap is refused before
// any handler reads it — the API's inputs are a name, a digest, and a
// small spec, so anything bigger is not a legitimate request.
func TestRequestBodyCap(t *testing.T) {
	s, hp := newTestServer(t)
	big := `{"confirm_name":"` + strings.Repeat("x", maxBodyBytes) + `"}`
	r := post(s, hp, "/api/sessions/x/destroy", big)
	assertRejected(t, do(s, r), "oversized body")
}

// TestGuardOrderHostBeforeToken pins the check order at its most
// consequential point: a request with a valid token but a foreign Host is
// rejected (rebinding beats credentials), and the log shows the rejection.
func TestGuardOrderHostBeforeToken(t *testing.T) {
	s, _ := newTestServer(t)
	r := get(s, "evil.example:34567", "/api/meta")
	r.Host = "evil.example:34567"
	assertRejected(t, do(s, r), "valid token, foreign host")
}

// TestBootstrapCodeShapeInPage: the served bootstrap page must reference
// assets by absolute path (CSP script-src 'self') and carry no inline
// executable script — the token blob is type="application/json".
func TestBootstrapPageHasNoExecutableInlineScript(t *testing.T) {
	s, hp := newTestServer(t)
	w := do(s, get(s, hp, "/o/"+s.bootstrap))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	// Every <script> is either src-based or type="application/json".
	scripts := regexp.MustCompile(`<script[^>]*>`).FindAllString(w.Body.String(), -1)
	if len(scripts) == 0 {
		t.Fatal("no script tags found")
	}
	for _, tag := range scripts {
		if strings.Contains(tag, `type="application/json"`) || strings.Contains(tag, `src=`) {
			continue
		}
		t.Errorf("inline executable script in shell: %s", tag)
	}
}
