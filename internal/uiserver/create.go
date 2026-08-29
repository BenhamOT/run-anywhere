package uiserver

// M8: composing a NEW sandbox in the human's window — the GUI face of
// `sandbox preflight` + `sandbox start`.
//
// Why a GUI composer is legitimate here, in the same words M4 earned for
// editing: the digest machinery exists to protect the human from an
// AGENT's proposals. On this path the human IS the composer — they typed
// the hosts into a form on their own machine, and there is no agent to be
// protected from. This is the CLI's interactive `sandbox start` (render
// the summary, ask y/N, start with the spec's own digest) with a form in
// front of it, not a way around the ceremony.
//
// So the ceremony is kept, and the obligations are exactly M4's:
//
//   - The summary is Spec.Render() VERBATIM. The structured pane beside it
//     is layout, never a second source of truth.
//   - The apply step echoes the digest the preview displayed, and the
//     server recomputes it from the spec that will actually boot and
//     refuses a mismatch. A digest is a check, never an input to trust.
//   - Every refusal happens before anything is rendered: a summary shown
//     for a policy that cannot start has already spent the human's
//     attention.
//
// What this route deliberately does NOT do:
//
//   - It does not fetch a github.com URL. The repo dir is a grant, and it
//     rides the summary and the digest, so it must be a real resolved path
//     BEFORE the human reads it — which would put a network download inside
//     a preview route that the route table promises is disk-only. The UI
//     takes a local checkout; the CLI still fetches (`sandbox preflight
//     <github-url>` prints the resolved path).
//   - It does not reuse a name that already exists. Re-attaching to a
//     persistent environment is `resume`, and re-binding its disk to a new
//     policy is `update` — both of which have their own approval story.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"runanywhere/internal/approval"
	"runanywhere/internal/approval/queue"
	"runanywhere/internal/capability"
	"runanywhere/internal/egress/registry"
	"runanywhere/internal/session"
	"runanywhere/internal/toolchain"
)

// newView is what the composer form starts from: the vocabularies this
// binary can actually provision and grant, plus the facts the form's
// captions need. It boots nothing and reads only disk.
type newView struct {
	Runtimes     []string `json:"runtimes"`
	Capabilities []string `json:"capabilities"`
	Managers     []string `json:"package_managers"`
	// SuggestedName is the first free "box-N" on this machine, so the
	// common case is one click rather than an invention.
	SuggestedName string `json:"suggested_name"`
	// DefaultIdleSeconds is what idle_seconds = 0 means, so the form can
	// say it rather than leave the human to guess.
	DefaultIdleSeconds int `json:"default_idle_seconds"`
	// RequireGUI mirrors approval.require_gui: on such a machine a start
	// above zero-grant must be approved in this window, which is exactly
	// what this flow does. It is shown so the human knows why.
	RequireGUI bool   `json:"require_gui"`
	Source     string `json:"source"`
}

func (s *Server) handleNew(w http.ResponseWriter, r *http.Request) {
	infos, err := s.ops.List()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	taken := map[string]bool{}
	for _, in := range infos {
		taken[in.State.Spec.Name] = true
	}
	name := ""
	for i := 1; i <= 999; i++ {
		candidate := "box-" + strconv.Itoa(i)
		if !taken[candidate] {
			name = candidate
			break
		}
	}
	writeJSON(w, http.StatusOK, newView{
		Runtimes:           toolchain.Names(),
		Capabilities:       capability.Names(),
		Managers:           registry.Managers(),
		SuggestedName:      name,
		DefaultIdleSeconds: int(session.DefaultIdle.Seconds()),
		RequireGUI:         queue.RequireGUI(),
		Source:             "disk",
	})
}

// planRequest carries the draft — the FULL policy, exactly as the form
// holds it. There is no delta here and there cannot be one: nothing exists
// yet to leave alone.
type planRequest struct {
	Spec session.Spec `json:"spec"`
}

// planView is the review step: the summary a human approves, the digest
// that pins this exact policy, and the CLI command that would boot the
// same thing — so what the window does stays checkable from a terminal.
type planView struct {
	Summary   string `json:"summary"` // Spec.Render(), verbatim
	Digest    string `json:"digest"`
	ZeroGrant bool   `json:"zero_grant"`
	// StartCommand boots exactly this policy from a terminal.
	StartCommand string `json:"start_command"`
	// The expansions a capability or a registry grant hides behind a name.
	// Layout only — the summary above already states them.
	EffectiveHosts       []string `json:"effective_hosts,omitempty"`
	EffectiveSecretNames []string `json:"effective_secret_names,omitempty"`
	RegistryHosts        []string `json:"registry_hosts,omitempty"`
	Source               string   `json:"source"`
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	var req planRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON: {\"spec\": {...}}", Kind: "invalid", Source: "disk"})
		return
	}
	spec, ok := s.resolveNewDraft(w, "create preview", req.Spec)
	if !ok {
		return
	}
	pf := approval.Make(spec)
	writeJSON(w, http.StatusOK, planView{
		Summary:              pf.Summary,
		Digest:               pf.Digest,
		ZeroGrant:            pf.ZeroGrant,
		StartCommand:         pf.StartCommand,
		EffectiveHosts:       spec.EffectiveHosts(),
		EffectiveSecretNames: spec.EffectiveSecretNames(),
		RegistryHosts:        spec.RegistryHosts(),
		Source:               "disk",
	})
}

// createRequest is the apply step. Digest is what the preview displayed;
// the server recomputes it from the submitted spec and refuses a mismatch,
// so an approval cannot apply a policy other than the one that was shown.
// Process is the optional first managed process, started in the same job
// once the box is up. It is NOT part of the digest, deliberately: a managed
// process is not a grant — it runs what the approved policy already permits,
// exactly as it would if the human started it from the Processes panel one
// click later — so it rides next to the ceremony, never inside it.
type createRequest struct {
	Spec    session.Spec  `json:"spec"`
	Digest  string        `json:"digest"`
	Process *processDraft `json:"process,omitempty"`
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON: {\"spec\": {...}, \"digest\": ...}", Kind: "invalid", Source: "disk"})
		return
	}
	// The process is validated BEFORE the digest gate and the boot, like
	// every other refusal: a box booted for a process that cannot start is
	// a box the human did not ask for.
	proc := req.Process
	if proc != nil {
		procSession := strings.TrimSpace(req.Spec.Name)
		if procSession == "" {
			procSession = composeJobKey
		}
		refuseProc := func(e apiError) {
			s.recordRefusal(procSession, "create", e)
			writeAPIError(w, http.StatusBadRequest, e)
		}
		proc.Name = strings.TrimSpace(proc.Name)
		proc.Command = strings.TrimSpace(proc.Command)
		if proc.Name == "" && proc.Command == "" {
			proc = nil
		} else {
			if err := session.ValidateProcessName(proc.Name); err != nil {
				refuseProc(apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
				return
			}
			if proc.Command == "" {
				refuseProc(apiError{Error: "the first process needs a command", Kind: "invalid", Source: "disk"})
				return
			}
			if proc.ReadyPort < 0 || proc.ReadyPort > 65535 {
				refuseProc(apiError{Error: "the first process's ready_port must be a port number", Kind: "invalid", Source: "disk"})
				return
			}
		}
	}
	spec, ok := s.resolveNewDraft(w, "create", req.Spec)
	if !ok {
		return
	}
	if want := spec.Digest(); req.Digest != want {
		e := apiError{
			Error:  "the digest does not match this policy — the draft changed since the preview",
			Kind:   "invalid",
			Source: "disk",
			Hint:   "preview the policy again and approve what it shows",
		}
		s.recordRefusal(spec.Name, "create", e)
		writeAPIError(w, http.StatusConflict, e)
		return
	}
	// The boot log is streamed into the job's transcript: a first boot on a
	// machine downloads a guest image of several hundred MB, and a progress
	// bar that says nothing for six minutes reads as a hang.
	s.startStreamingJob(w, spec.Name, "create", func(ctx context.Context, emit func(string)) error {
		if err := s.ops.Create(ctx, spec, &lineEmitter{emit: emit}); err != nil {
			return err
		}
		if proc == nil {
			return nil
		}
		emit("starting process " + proc.Name + ": $ " + proc.Command)
		if proc.ReadyPort > 0 && !portForwarded(spec, proc.ReadyPort) {
			emit(fmt.Sprintf("note: the approved policy does not forward guest port %d — the process can run, but this machine cannot reach it", proc.ReadyPort))
		}
		if err := s.ops.StartProcess(ctx, spec.Name, proc.Name, session.ProcessOptions{
			Command:   proc.Command,
			ReadyPort: proc.ReadyPort,
			// Autostart nil, ConfirmAutostart never sent — the same contract
			// as the Processes panel: this surface cannot arm autostart.
		}); err != nil {
			return fmt.Errorf("the box booted, but starting process %s failed: %w", proc.Name, err)
		}
		emit("process " + proc.Name + " is running")
		return nil
	})
}

// resolveNewDraft decodes, resolves and validates a submitted draft.
// Everything that can refuse this policy runs HERE, so preview and create
// refuse identically and neither renders a summary for a start that cannot
// happen. Each refusal goes into the request memory under verb, so a later
// assist or compose run can explain "the UI would not let me".
func (s *Server) resolveNewDraft(w http.ResponseWriter, verb string, spec session.Spec) (session.Spec, bool) {
	spec.Name = strings.TrimSpace(spec.Name)
	sessionForLog := spec.Name
	if sessionForLog == "" {
		sessionForLog = composeJobKey
	}
	refuse := func(status int, e apiError) {
		s.recordRefusal(sessionForLog, verb, e)
		writeAPIError(w, status, e)
	}
	// The name becomes a directory under the session root, so it is
	// validated before anything touches the filesystem — the same guard the
	// `named` wrapper applies to a name that arrives in a path.
	if err := session.ValidateName(spec.Name); err != nil {
		refuse(http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
		return session.Spec{}, false
	}
	normalizeSpec(&spec)
	repo, err := resolveRepoDir(spec.RepoDir)
	if err != nil {
		refuse(http.StatusBadRequest, apiError{
			Error:  err.Error(),
			Kind:   "invalid",
			Source: "disk",
			Hint:   "the window mounts a local checkout; `runanywhere sandbox preflight <github-url>` fetches a repository and prints the path it resolved to",
		})
		return session.Spec{}, false
	}
	spec.RepoDir = repo
	// Validate canonicalises hosts and capabilities in place and refuses
	// what no backend here can enforce — wildcards included.
	if err := spec.Validate(); err != nil {
		refuse(http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "disk"})
		return session.Spec{}, false
	}
	// A name that already exists is refused rather than reused: attaching to
	// a persistent environment is `resume`, and moving one onto a new policy
	// is `update` — each with its own approval story, neither of them this.
	switch _, err := s.ops.Info(spec.Name); {
	case err == nil:
		refuse(http.StatusConflict, apiError{
			Error:  "a session named \"" + spec.Name + "\" already exists on this machine",
			Kind:   "invalid",
			Source: "disk",
			Hint:   "pick another name; a stopped persistent environment comes back with resume, and its policy changes with edit",
		})
		return session.Spec{}, false
	case errors.Is(err, os.ErrNotExist):
		// Free.
	default:
		refuse(http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return session.Spec{}, false
	}
	return spec, true
}

// resolveRepoDir turns what the human typed into the absolute path the
// spec will record — the path that goes on the approval summary and into
// the digest, so it is resolved here and never later. A github.com URL is
// refused with its own message rather than treated as a path: the fetch
// belongs to a route that may touch the network, and this one may not.
func resolveRepoDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", nil
	}
	if strings.Contains(dir, "github.com") || strings.Contains(dir, "://") {
		return "", fmt.Errorf("%q is a URL — this window mounts a directory that already exists on this machine, and does not download anything", dir)
	}
	if strings.HasPrefix(dir, "~") {
		// The shell expands this; an HTTP body has no shell, and a literal
		// "~" directory would silently mount the wrong thing.
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, strings.TrimPrefix(dir, "~"))
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("repo dir %q cannot be read: %w", abs, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("repo dir %q is not a directory", abs)
	}
	return abs, nil
}

// lineEmitter adapts session.Start's Progress writer onto a job's
// transcript, one whole line at a time. The boot log arrives in arbitrary
// chunks, and a transcript of fragments is not a transcript.
type lineEmitter struct {
	emit func(string)
	buf  []byte
}

func (l *lineEmitter) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(l.buf[:i]), "\r")
		l.buf = l.buf[i+1:]
		if strings.TrimSpace(line) != "" {
			l.emit(line)
		}
	}
	// A daemon that never emits a newline must not grow this buffer without
	// bound; the job's own transcript cap covers the rest.
	if len(l.buf) > 8<<10 {
		l.buf = l.buf[len(l.buf)-(4<<10):]
	}
	return len(p), nil
}

var _ io.Writer = (*lineEmitter)(nil)
