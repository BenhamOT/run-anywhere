package uiserver

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"

	"runanywhere/internal/approval"
	"runanywhere/internal/capability"
	"runanywhere/internal/session"
	"runanywhere/internal/toolchain"
)

// Log tails are clamped so a runaway session log cannot be pulled through
// the API in one response.
const (
	defaultLogLines = 200
	maxLogLines     = 2000
	maxLogBytes     = 256 << 10
)

// apiError is every error the API returns. Error is the session layer's
// message byte-for-byte — those messages carry the recovery instructions
// ("otherwise `kill <pid>`, then run this again") and rewriting them would
// discard the useful half. Hint is where uiserver's own words go, as a
// separate field, so the two voices never blend.
type apiError struct {
	Error  string `json:"error"`
	Kind   string `json:"kind"` // not_running|timeout|invalid|not_found|unknown
	Source string `json:"source"`
	Hint   string `json:"hint,omitempty"`
}

func writeAPIError(w http.ResponseWriter, status int, e apiError) {
	writeJSON(w, status, e)
}

// named wraps a handler that takes a session name from the path. The name
// is validated BEFORE anything touches the seam: it becomes a filesystem
// path under the session root, and a router's wildcard blocks a literal
// "/" but not "..". A failed name never reaches the seam at all.
func (s *Server) named(h func(w http.ResponseWriter, r *http.Request, name string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := session.ValidateName(name); err != nil {
			writeAPIError(w, http.StatusBadRequest, apiError{
				Error:  err.Error(),
				Kind:   "invalid",
				Source: "disk",
			})
			return
		}
		h(w, r, name)
	}
}

// sessionRow is one row of the session list: the same Info `sandbox list`
// prints, plus the two facts the UI leads with — whether the policy grants
// anything at all, and what the durable disk costs.
type sessionRow struct {
	session.Info
	ZeroGrant bool  `json:"zero_grant"`
	DiskBytes int64 `json:"disk_bytes,omitempty"`
}

// makeRow builds one row. Uptime is deliberately dropped: it is a string
// that changes every second, which would make every SSE snapshot hash
// differently and turn "broadcast only on change" into "broadcast every
// tick" for any running box. The client computes uptime from state.booted.
func makeRow(in session.Info) sessionRow {
	in.Uptime = ""
	return sessionRow{Info: in, ZeroGrant: in.State.Spec.ZeroGrant()}
}

type sessionsView struct {
	Sessions []sessionRow `json:"sessions"`
	Source   string       `json:"source"`
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	infos, err := s.ops.List()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	rows := make([]sessionRow, 0, len(infos))
	for _, in := range infos {
		row := makeRow(in)
		if in.State.Spec.Persist {
			row.DiskBytes = s.ops.DiskBytes(in.State.Spec.Name)
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, sessionsView{Sessions: rows, Source: "disk"})
}

type sessionView struct {
	sessionRow
	Source string `json:"source"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, name string) {
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return
	}
	row := makeRow(info)
	if info.State.Spec.Persist {
		row.DiskBytes = s.ops.DiskBytes(name)
	}
	writeJSON(w, http.StatusOK, sessionView{sessionRow: row, Source: "disk"})
}

// capabilityView is one named capability's expansion, so the policy pane
// can annotate which hosts and secrets each capability contributed.
type capabilityView struct {
	Name        string   `json:"name"`
	Summary     string   `json:"summary,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
	SecretNames []string `json:"secret_names,omitempty"`
	Hosts       []string `json:"hosts,omitempty"`
}

// policyView is a session's full approved policy. Summary is Spec.Render()
// VERBATIM — the exact bytes the human approved. A re-worded rendering
// would be a second source of truth for the approval screen, which is the
// bug class the digest exists to close; the structured fields beside it are
// for layout, never for meaning.
type policyView struct {
	Summary              string            `json:"summary"`
	Digest               string            `json:"digest"`
	ZeroGrant            bool              `json:"zero_grant"`
	EffectiveHosts       []string          `json:"effective_hosts,omitempty"`
	EffectiveSecretNames []string          `json:"effective_secret_names,omitempty"`
	RegistryHosts        []string          `json:"registry_hosts,omitempty"`
	Capabilities         []capabilityView  `json:"capabilities,omitempty"`
	Runtime              string            `json:"runtime,omitempty"`
	PackageManager       string            `json:"package_manager,omitempty"`
	Packages             []string          `json:"packages,omitempty"`
	ForwardPorts         []int             `json:"forward_ports,omitempty"`
	SetEnv               map[string]string `json:"set_env,omitempty"`
	Persist              bool              `json:"persist"`
	IdleSeconds          int               `json:"idle_seconds"`
	MaxAgeSeconds        int               `json:"max_age_seconds"`
	// CloneCommand boots a NEW session under this same policy — it does not
	// reattach to this one, and it still needs the approval step.
	CloneCommand string `json:"clone_command"`
	Source       string `json:"source"`
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request, name string) {
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return
	}
	spec := info.State.Spec
	view := policyView{
		Summary:              spec.Render(),
		Digest:               spec.Digest(),
		ZeroGrant:            spec.ZeroGrant(),
		EffectiveHosts:       spec.EffectiveHosts(),
		EffectiveSecretNames: spec.EffectiveSecretNames(),
		RegistryHosts:        spec.RegistryHosts(),
		Packages:             spec.Packages,
		ForwardPorts:         spec.ForwardPorts,
		SetEnv:               spec.SetEnv,
		Persist:              spec.Persist,
		IdleSeconds:          spec.IdleSeconds,
		MaxAgeSeconds:        spec.MaxAgeSeconds,
		CloneCommand:         approval.Make(spec).StartCommand,
		Source:               "disk",
	}
	if rt, err := toolchain.Lookup(spec.Runtime); err == nil {
		view.Runtime = rt.Name
		if len(spec.Packages) > 0 {
			view.PackageManager = rt.PackageManager
		}
	}
	for _, cname := range spec.Capabilities {
		cv := capabilityView{Name: cname}
		if c, err := capability.Lookup(cname); err == nil {
			cv.Name = c.Name
			cv.Summary = c.Summary
			cv.Scopes = c.Scopes
			cv.SecretNames = c.SecretNames
			hosts, _ := capability.Expand([]string{cname})
			cv.Hosts = hosts
		}
		view.Capabilities = append(view.Capabilities, cv)
	}
	writeJSON(w, http.StatusOK, view)
}

type logsView struct {
	Log       string `json:"log"`
	Truncated bool   `json:"truncated,omitempty"`
	Source    string `json:"source"`
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, name string) {
	// Existence first, so "no such session" and "log unreadable" stay
	// distinct kinds for a caller with a valid token.
	if _, err := s.ops.Info(name); err != nil {
		writeInfoError(w, name, err)
		return
	}
	lines := defaultLogLines
	if q := r.URL.Query().Get("n"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, apiError{Error: "n must be an integer", Kind: "invalid", Source: "disk"})
			return
		}
		lines = n
	}
	if lines < 1 {
		lines = 1
	}
	if lines > maxLogLines {
		lines = maxLogLines
	}
	out, err := s.ops.Logs(name, lines)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	truncated := false
	if len(out) > maxLogBytes {
		out = out[len(out)-maxLogBytes:]
		// Cut at a line boundary so the first visible line is whole.
		if i := strings.IndexByte(out, '\n'); i >= 0 && i+1 < len(out) {
			out = out[i+1:]
		}
		truncated = true
	}
	writeJSON(w, http.StatusOK, logsView{Log: out, Truncated: truncated, Source: "disk"})
}

// writeInfoError maps a seam Info error onto the API error shape: a name
// nothing claims is not_found; anything else is passed through verbatim.
func writeInfoError(w http.ResponseWriter, name string, err error) {
	if errors.Is(err, os.ErrNotExist) {
		writeAPIError(w, http.StatusNotFound, apiError{
			Error:  "no session named \"" + name + "\"",
			Kind:   "not_found",
			Source: "disk",
			Hint:   "`runanywhere sandbox list` shows what exists on this machine",
		})
		return
	}
	writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
}
