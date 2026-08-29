// Package uiserver is RunAnywhere's human-facing surface: a loopback HTTP
// server with an embedded browser UI that lists every sandbox on the
// machine, shows each one's full approved policy, and controls its
// lifecycle. It is the one surface whose user is the human operator — the
// CLI and the MCP server serve the agent.
//
// The security posture is the point, so it is stated here rather than
// discovered. A loopback listener that can destroy a VM is a remote-destroy
// button if any of this is wrong:
//
//   - Loopback is NOT a permission boundary: every uid on the machine can
//     connect to a TCP loopback port, and TCP has no peer-credential check.
//     The bearer token is the only boundary between this server and other
//     local users. It is 32 bytes from crypto/rand, compared in constant
//     time, held in a 0600 file under the session root, and removed on
//     every exit path.
//   - DNS rebinding: any website can re-resolve its own hostname to
//     127.0.0.1, after which its JS makes requests the browser believes are
//     same-origin — so Origin and Sec-Fetch-* are forgeable from there. The
//     defence is a strict Host allowlist, checked before routing: exactly
//     "127.0.0.1:<our port>". Not "localhost" (a poisoned hosts file
//     resolves it anywhere, and nothing needs it), not "[::1]" (never
//     bound).
//   - CSRF: a blind cross-origin POST is all a destroy needs. Every
//     mutating route requires all four of: the POST method (OPTIONS is
//     rejected outright, so a CORS preflight can never succeed),
//     Content-Type exactly "application/json" (not one of the three
//     CORS-simple types, so it cannot be sent without a preflight), the
//     X-RunAnywhere-Token header, and an Origin of exactly
//     "http://127.0.0.1:<port>". No Access-Control-* header appears on any
//     route, any status, ever. No cookies, ever: cookies ignore ports (any
//     localhost dev server could read or overwrite ours) and are sent
//     automatically, which is CSRF by construction.
//   - URL leakage: the token never appears in a URL. The one URL-shaped
//     secret is the bootstrap code — single-use, short-lived, spent by the
//     first GET /o/<code>, which hands the browser the real token inside a
//     non-executable JSON script blob. What terminal scrollback keeps is a
//     spent value.
//   - Uniform rejection: every failure before a handler — wrong Host, bad
//     method, missing or wrong token, a session name that fails validation
//     — is a byte-identical empty 404, with the token checked before
//     existence, so a scanner cannot tell "bad token" from "no such
//     session".
//
// What cannot be defended, stated plainly: code running as this uid can
// read the token file or simply run the CLI — the UI grants same-uid code
// no privilege it did not already have; a browser extension with localhost
// host permissions can read the token from sessionStorage; root owns the
// machine; and the bootstrap URL sits in terminal scrollback until it is
// spent. See docs/uiserver.md.
package uiserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"runanywhere/internal/session"
)

//go:embed assets
var assetsFS embed.FS

const (
	// tokenFileName lives directly under the session root. It must be a
	// file, not a directory: session.List treats every directory under the
	// root as a claim on a session name, and would render a "ui" dir as a
	// dead session. The 0600 mode on the file does all the access work —
	// session roots are 0755, so the directory protects nothing.
	tokenFileName = ".ui-token"

	// bootstrapTTL bounds how long the printed URL is worth anything even
	// if it is never opened.
	bootstrapTTL = 2 * time.Minute

	// maxBodyBytes caps every request body; the API's inputs are a session
	// name, a digest, and a small spec.
	maxBodyBytes = 4 << 10

	defaultPoll     = time.Second
	minPoll         = 250 * time.Millisecond
	defaultIdleExit = 60 * time.Minute
)

// securityHeaders go on every response, including rejections and the SSE
// stream. The CSP has no unsafe-inline and no unsafe-eval — possible only
// because the frontend is hand-written files with no framework — and
// no-store keeps pages that carry the token blob and policy data out of the
// on-disk browser cache.
var securityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; " +
		"img-src 'self' data:; connect-src 'self'; object-src 'none'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options":        "DENY",
	"Referrer-Policy":        "no-referrer",
	"Cache-Control":          "no-store",
}

// Options configures a Server. The zero value is fully usable.
type Options struct {
	// Root is the session state root; empty means session.DefaultRoot()
	// (which honours RUNANYWHERE_SESSION_ROOT).
	Root string
	// Addr is the listen address; empty means "127.0.0.1:0". Anything but
	// 127.0.0.1 is refused at New, before a listener exists.
	Addr string
	// Poll is the disk-poll interval behind the SSE stream; 0 means 1s,
	// and anything under 250ms is raised to 250ms.
	Poll time.Duration
	// IdleExit shuts the server down after this long with no requests,
	// bounding how long the listener and the token file exist. 0 means 60
	// minutes; negative means never.
	IdleExit time.Duration
}

// Server is the UI server. Build one with New; it is not usable otherwise.
type Server struct {
	version  string
	logw     io.Writer
	root     string
	addr     string
	poll     time.Duration
	idleExit time.Duration

	// token is the bearer secret every /api request must present;
	// bootstrap is the single-use URL code that hands the browser the
	// token. Both are 32 bytes of crypto/rand, hex-encoded.
	token     string
	bootstrap string

	// now is the clock, injectable so expiry is testable.
	now func() time.Time

	mu            sync.Mutex
	hostPort      string // "127.0.0.1:<port>" once listening; the Host allowlist
	bootstrapExp  time.Time
	bootstrapUsed bool
	lastActivity  time.Time
	// decisionNonce gates the approval-decision route; minted by each GET
	// /api/approvals, held only in memory. See handleDecision.
	decisionNonce string
	// approvalDir overrides the queue location in tests; "" = the real one.
	approvalDir string

	// ops is the seam onto internal/session — the type-enforced scope of
	// what this server can do to a box. Tests swap in a fake.
	ops sessions
	// assist runs the operator's own Claude Code CLI against a session's
	// MCP surface — see assist.go. Tests swap in a fake.
	assist assistRunner
	// jobs runs the lifecycle verbs server-side, one per session at a
	// time, on contexts the browser tab cannot cancel.
	jobs *jobRunner
	// activity is the request memory: finished jobs and refused requests,
	// kept on disk so the assist and compose runs can troubleshoot what the
	// operator tried before. See activity.go.
	activity *activityLog
	// sse pushes disk-state snapshots to subscribed browsers.
	sse *sseHub

	mux     *http.ServeMux
	handler http.Handler
	// routes lists every registered "METHOD pattern", so a test can pin
	// the surface to a literal list: adding an exec or file route fails a
	// test instead of passing review.
	routes []string
}

// New builds a Server. It returns an error rather than deferring to Serve
// because it must fail closed on a non-loopback address: "--addr 0.0.0.0"
// is a remote-destroy button and is refused before a listener can exist.
// There is deliberately no way to serve beyond loopback — remote access is
// `ssh -L`.
func New(version string, logw io.Writer, opts Options) (*Server, error) {
	root := opts.Root
	if root == "" {
		var err error
		if root, err = session.DefaultRoot(); err != nil {
			return nil, err
		}
	}
	addr := opts.Addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--addr %q: %w", addr, err)
	}
	if host != "127.0.0.1" {
		return nil, fmt.Errorf("refusing to listen on %q — the UI can stop and destroy sandboxes, so it serves loopback (127.0.0.1) only; reach it from another machine with `ssh -L`", addr)
	}
	poll := opts.Poll
	switch {
	case poll == 0:
		poll = defaultPoll
	case poll < minPoll:
		poll = minPoll
	}
	idleExit := opts.IdleExit
	switch {
	case idleExit == 0:
		idleExit = defaultIdleExit
	case idleExit < 0:
		idleExit = 0 // never
	}
	if logw == nil {
		logw = io.Discard
	}
	s := &Server{
		version:   version,
		logw:      logw,
		root:      root,
		addr:      addr,
		poll:      poll,
		idleExit:  idleExit,
		token:     randomHex(),
		bootstrap: randomHex(),
		now:       time.Now,
		ops:       diskOps{root: root},
		assist:    newClaudeCLI(root),
	}
	s.mu.Lock()
	s.bootstrapExp = s.now().Add(bootstrapTTL)
	s.lastActivity = s.now()
	s.mu.Unlock()
	s.activity = newActivityLog(root, s.now)
	s.jobs = newJobRunner(s.now)
	s.jobs.onDone = s.recordJob
	s.sse = newSSEHub(s)
	s.handler = s.buildHandler()
	return s, nil
}

func randomHex() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("uiserver: crypto/rand failed: %v", err)) // no secure token, no server
	}
	return hex.EncodeToString(b)
}

// Handler returns the whole HTTP surface, every check included — what the
// tests exercise, and everything Serve wires to the listener.
func (s *Server) Handler() http.Handler { return s.handler }

// URL is the server's base URL once it is listening, "" before.
func (s *Server) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hostPort == "" {
		return ""
	}
	return "http://" + s.hostPort
}

func (s *Server) setHostPort(hp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hostPort = hp
}

func (s *Server) getHostPort() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostPort
}

func (s *Server) tokenPath() string { return filepath.Join(s.root, tokenFileName) }

// writeTokenFile stores the token at <root>/.ui-token, mode 0600,
// temp-then-rename so a reader never sees a partial secret.
func (s *Server) writeTokenFile() error {
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return err
	}
	tmp := s.tokenPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(s.token+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.tokenPath())
}

// Serve runs the server until ctx is cancelled, the idle-exit deadline
// passes, or the listener fails. It prints the single-use bootstrap URL to
// w and deliberately does not open a browser: `open`/`xdg-open` would put
// the URL in another process's argv, and /proc/*/cmdline is world-readable
// on Linux. The token file is removed on every exit path.
func (s *Server) Serve(ctx context.Context, w io.Writer) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	s.setHostPort(ln.Addr().String())

	if err := s.writeTokenFile(); err != nil {
		return err
	}
	defer os.Remove(s.tokenPath())

	s.mu.Lock()
	s.bootstrapExp = s.now().Add(bootstrapTTL)
	s.lastActivity = s.now()
	bootstrapURL := fmt.Sprintf("http://%s/o/%s", s.hostPort, s.bootstrap)
	s.mu.Unlock()

	fmt.Fprintf(w, "RunAnywhere UI %s — session root %s\n\n", s.version, s.root)
	fmt.Fprintf(w, "  %s\n\n", bootstrapURL)
	fmt.Fprintf(w, "Open that link yourself; it is single-use and expires in %s.\n", bootstrapTTL)
	if s.idleExit > 0 {
		fmt.Fprintf(w, "The server exits after %s without a request. Ctrl-C stops it now.\n", s.idleExit)
	} else {
		fmt.Fprintf(w, "Ctrl-C stops the server.\n")
	}

	srv := &http.Server{
		Handler: s.handler,
		// WriteTimeout stays 0 or the SSE stream dies mid-subscription;
		// the rest bounds what a hostile local client can hold open.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	var idleC <-chan time.Time
	if s.idleExit > 0 {
		// The watchdog granularity scales with the deadline so a short
		// idle-exit (tests) still fires promptly.
		tick := s.idleExit / 4
		if tick > 30*time.Second {
			tick = 30 * time.Second
		}
		if tick < 50*time.Millisecond {
			tick = 50 * time.Millisecond
		}
		t := time.NewTicker(tick)
		defer t.Stop()
		idleC = t.C
	}
	shutdown := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
		srv.Close()
		<-errc
	}
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(w, "\nShutting down.")
			shutdown()
			return nil
		case <-idleC:
			s.mu.Lock()
			idle := s.now().Sub(s.lastActivity)
			s.mu.Unlock()
			if idle >= s.idleExit {
				fmt.Fprintf(w, "\nNo requests for %s — exiting.\n", s.idleExit)
				shutdown()
				return nil
			}
		case err := <-errc:
			if err == http.ErrServerClosed {
				return nil
			}
			return err
		}
	}
}

// touch records client activity for the idle-exit clock. Only requests that
// pass the guard count — a port scanner must not keep the token file alive.
func (s *Server) touch() {
	s.mu.Lock()
	s.lastActivity = s.now()
	s.mu.Unlock()
}

// buildHandler assembles the mux behind the guard. Every route goes
// through s.route, which records it for TestNoExecOrFileRoutes — the test
// that keeps this surface from quietly growing an exec or a file read.
func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	s.route(mux, http.MethodGet, "/{$}", func(w http.ResponseWriter, r *http.Request) {
		s.serveShell(w, false)
	})
	s.route(mux, http.MethodGet, "/o/{code}", s.handleBootstrap)
	s.route(mux, http.MethodGet, "/assets/app.js", s.asset("app.js", "text/javascript; charset=utf-8"))
	s.route(mux, http.MethodGet, "/assets/app.css", s.asset("app.css", "text/css; charset=utf-8"))
	s.route(mux, http.MethodGet, "/api/meta", s.handleMeta)
	s.route(mux, http.MethodGet, "/api/sessions", s.handleSessions)
	s.route(mux, http.MethodGet, "/api/sessions/{name}", s.named(s.handleSession))
	s.route(mux, http.MethodGet, "/api/sessions/{name}/policy", s.named(s.handlePolicy))
	s.route(mux, http.MethodGet, "/api/sessions/{name}/logs", s.named(s.handleLogs))
	s.route(mux, http.MethodGet, "/api/events", s.handleEvents)
	s.route(mux, http.MethodGet, "/api/jobs/{id}", s.handleJob)
	// The five daemon-contacting routes — every one POST, every one an
	// explicit user action. probe answers a question; the rest are jobs.
	s.route(mux, http.MethodPost, "/api/sessions/{name}/probe", s.named(s.handleProbe))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/pause", s.named(s.handlePause))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/resume", s.named(s.handleResume))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/stop", s.named(s.handleStop))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/destroy", s.named(s.handleDestroy))
	// M4: policy editing through session.Update — the GUI face of
	// `sandbox update`. edit feeds the form, preview renders the diff and
	// the transition digest, update applies exactly what preview showed.
	s.route(mux, http.MethodGet, "/api/sessions/{name}/edit", s.named(s.handleEdit))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/preview", s.named(s.handlePreview))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/update", s.named(s.handleUpdate))
	// M5: the approval queue — the UI displays and decides; it never
	// composes a request.
	s.route(mux, http.MethodGet, "/api/approvals", s.handleApprovals)
	s.route(mux, http.MethodPost, "/api/approvals/{id}/decision", s.handleDecision)
	// M6: assist — the operator describes a process, the server runs the
	// operator's own Claude Code CLI, and Claude sets the process up through
	// the runanywhere MCP tools, under the already-approved policy.
	s.route(mux, http.MethodPost, "/api/sessions/{name}/assist", s.named(s.handleAssist))
	// M7: manual process control — the same verbs the CLI and MCP already
	// serve, for the human directly. A managed process is not a grant; see
	// processes.go for the scope statement.
	s.route(mux, http.MethodPost, "/api/sessions/{name}/processes", s.named(s.handleProcessStart))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/processes/{proc}/stop", s.named(s.handleProcessStop))
	s.route(mux, http.MethodPost, "/api/sessions/{name}/processes/{proc}/restart", s.named(s.handleProcessRestart))
	// M8: composing a new sandbox. The same three-step shape as the M4
	// editor — vocabulary, then a preview that boots nothing, then an apply
	// that recomputes the digest of what the preview showed. The human is
	// the composer here, which is what makes a composer in this window
	// legitimate; create.go states the ceremony that goes with it.
	s.route(mux, http.MethodGet, "/api/new", s.handleNew)
	s.route(mux, http.MethodPost, "/api/new/preview", s.handlePlan)
	s.route(mux, http.MethodPost, "/api/new/create", s.handleCreate)
	// M9: the agent-led composer. Claude DRAFTS a policy from the
	// operator's description; the draft prefills the form above and rides
	// the same preview/create ceremony — the composer and the approver are
	// different parties, which is the rule the M8 comment is really about.
	// The run has no tools (see compose.go), and nothing boots from it.
	s.route(mux, http.MethodPost, "/api/new/assist", s.handleComposeNew)
	// Everything else is the same empty 404 as every guard rejection.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { reject(w) })
	s.mux = mux
	return http.HandlerFunc(s.guard)
}

// route registers one handler and records the surface it adds. Only GET
// and POST exist here; the guard rejects every other method before routing.
func (s *Server) route(mux *http.ServeMux, method, pattern string, h http.HandlerFunc) {
	s.routes = append(s.routes, method+" "+pattern)
	switch method {
	case http.MethodGet:
		h = s.getOnly(h)
	case http.MethodPost:
		h = s.postOnly(h)
	default:
		panic("uiserver: route method must be GET or POST")
	}
	mux.HandleFunc(pattern, h)
}

// guard is every check that runs before routing, in a fixed order: Host →
// method → (mutating: Origin, Content-Type, body cap) → token → mux. The
// token is checked before the path is even routed, so "bad token" and "no
// such route/session" are indistinguishable from outside.
func (s *Server) guard(w http.ResponseWriter, r *http.Request) {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	defer func() { s.logRequest(r, rec.status) }()

	// Host first: the DNS-rebinding defence. A rebound page's requests
	// carry the attacker's hostname here, whatever they carry anywhere
	// else. Exact match only — never "localhost", never [::1].
	if r.Host != s.getHostPort() {
		reject(rec)
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Read routes; the token check below still applies to /api/.
	case http.MethodPost:
		// The CSRF gate, all checks unconditionally. OPTIONS is rejected
		// in the default arm, so a CORS preflight can never succeed and
		// therefore no cross-origin request beyond the "simple" set can
		// ever be sent — which is why the exact Content-Type check holds.
		if r.Header.Get("Origin") != "http://"+s.getHostPort() {
			reject(rec)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			reject(rec)
			return
		}
		if r.ContentLength > maxBodyBytes {
			reject(rec)
			return
		}
		r.Body = http.MaxBytesReader(rec, r.Body, maxBodyBytes)
	default:
		reject(rec)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !s.tokenOK(r.Header.Get("X-RunAnywhere-Token")) {
			reject(rec)
			return
		}
	}

	s.touch()
	s.mux.ServeHTTP(rec, r)
}

func (s *Server) tokenOK(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

// reject is the uniform refusal: 404, empty body, no WWW-Authenticate, no
// hint of which check failed. Anything distinguishable would let an
// unauthenticated caller map the surface.
func reject(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNotFound)
}

// getOnly turns any non-GET into the uniform rejection — a 404, not a 405,
// which would leak route existence to a caller without a token.
func (s *Server) getOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			reject(w)
			return
		}
		h(w, r)
	}
}

// postOnly is getOnly's mutating counterpart. The guard has already run the
// CSRF gate on every POST by the time this fires.
func (s *Server) postOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			reject(w)
			return
		}
		h(w, r)
	}
}

// handleBootstrap spends the single-use bootstrap code and serves the shell
// with the token blob. Everything wrong — unknown code, spent code, expired
// code — is the same empty 404.
func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if !s.spendBootstrap(r.PathValue("code")) {
		reject(w)
		return
	}
	s.serveShell(w, true)
}

func (s *Server) spendBootstrap(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bootstrapUsed || s.now().After(s.bootstrapExp) {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(code), []byte(s.bootstrap)) != 1 {
		return false
	}
	s.bootstrapUsed = true
	return true
}

// shellTokenMarker is the empty JSON blob in index.html that the bootstrap
// route fills in. The blob is type="application/json" — non-executable, so
// script-src 'self' needs no nonce; app.js reads it, moves the token to
// sessionStorage, and history.replaceState()s the spent code out of the
// address bar.
const shellTokenMarker = `<script type="application/json" id="ra-bootstrap">{}</script>`

func (s *Server) serveShell(w http.ResponseWriter, withToken bool) {
	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		reject(w)
		return
	}
	if withToken {
		blob, _ := json.Marshal(map[string]string{"token": s.token})
		filled := strings.Replace(shellTokenMarker, "{}", string(blob), 1)
		page = bytes.Replace(page, []byte(shellTokenMarker), []byte(filled), 1)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

// asset serves one embedded file by hand. Not http.FileServer: that sets
// Last-Modified and does range and directory handling this surface does not
// want, and every asset response must carry the same no-store headers as
// everything else.
func (s *Server) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := assetsFS.ReadFile("assets/" + name)
		if err != nil {
			reject(w)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Write(b)
	}
}

// metaView answers GET /api/meta. Source is "disk" — the field every JSON
// response carries, saying whether answering touched a daemon socket.
type metaView struct {
	Version string     `json:"version"`
	Root    string     `json:"root"`
	PollMS  int64      `json:"poll_ms"`
	Assist  assistMeta `json:"assist"`
	Source  string     `json:"source"`
}

// assistMeta is the assist pane's feature detection: a PATH lookup of the
// Claude CLI — disk only, so the page's polling stays invisible to daemons.
type assistMeta struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	assist := assistMeta{Available: true}
	if err := s.assist.Available(); err != nil {
		assist = assistMeta{Available: false, Reason: err.Error()}
	}
	writeJSON(w, http.StatusOK, metaView{
		Version: s.version,
		Root:    s.root,
		PollMS:  s.poll.Milliseconds(),
		Assist:  assist,
		Source:  "disk",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// logRequest writes one line per request. The bootstrap code is the one
// secret that ever appears in a path, so /o/ paths are logged redacted —
// the log writer must never contain it.
func (s *Server) logRequest(r *http.Request, status int) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/o/") {
		path = "/o/<redacted>"
	}
	fmt.Fprintf(s.logw, "ui: %s %s -> %d\n", r.Method, path, status)
}

// statusRecorder captures the status for the request log; Flush passes
// through so the SSE stream still streams.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
