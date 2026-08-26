package uiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"runanywhere/internal/session"
)

// The lifecycle routes. probe is synchronous — it answers a question; the
// four verbs run as jobs — they change what exists on the machine.
//
// probe is a POST by design, not oversight: it contacts the box, so it
// must never be triggerable by a link preview, a prefetch, or a rebound
// page's <img> tag. Only the CSRF-gated POST path can reach it.

// probeView is what "check live status" returns: the daemon's answer, not
// the disk's recollection.
type probeView struct {
	State     *session.State          `json:"state"`
	Processes []session.ProcessStatus `json:"processes"`
	Source    string                  `json:"source"` // always "daemon"
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request, name string) {
	st, err := s.ops.Ping(name)
	if err != nil {
		writeLifecycleError(w, err)
		return
	}
	procs, err := s.ops.ListProcesses(r.Context(), name)
	if err != nil {
		writeLifecycleError(w, err)
		return
	}
	if procs == nil {
		procs = []session.ProcessStatus{}
	}
	writeJSON(w, http.StatusOK, probeView{State: st, Processes: procs, Source: "daemon"})
}

// jobAccepted is a lifecycle POST's 202 body.
type jobAccepted struct {
	JobID  string `json:"job_id"`
	Source string `json:"source"`
}

// startJob runs one verb as a job and answers 202 — or 409 with the id of
// the job already holding the session, which the UI attaches to instead.
func (s *Server) startJob(w http.ResponseWriter, name, verb string, fn func(ctx context.Context) error) {
	s.startStreamingJob(w, name, verb, func(ctx context.Context, _ func(string)) error {
		return fn(ctx)
	})
}

// startStreamingJob is startJob for a verb that emits transcript lines
// while it runs (assist, create).
func (s *Server) startStreamingJob(w http.ResponseWriter, name, verb string, fn func(ctx context.Context, emit func(string)) error) {
	s.startResultJob(w, name, verb, func(ctx context.Context, emit func(string)) (any, error) {
		return nil, fn(ctx, emit)
	})
}

// startResultJob is startStreamingJob for a verb whose outcome is a value
// the browser needs (a compose job's spec draft, an assist job's
// policy-change request), carried on the job record as data.
func (s *Server) startResultJob(w http.ResponseWriter, name, verb string, fn func(ctx context.Context, emit func(string)) (any, error)) {
	id, err := s.jobs.start(name, verb, fn)
	var busy errJobRunning
	if errors.As(err, &busy) {
		writeJSON(w, http.StatusConflict, struct {
			jobAccepted
			Error string `json:"error"`
		}{jobAccepted{JobID: busy.id, Source: "daemon"}, "a job is already running for this session"})
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: err.Error(), Kind: "unknown", Source: "daemon"})
		return
	}
	writeJSON(w, http.StatusAccepted, jobAccepted{JobID: id, Source: "daemon"})
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request, name string) {
	s.startJob(w, name, "pause", func(ctx context.Context) error {
		_, err := s.ops.Pause(name)
		return err
	})
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request, name string) {
	s.startJob(w, name, "resume", func(ctx context.Context) error {
		_, err := s.ops.Resume(ctx, name)
		return err
	})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request, name string) {
	s.startJob(w, name, "stop", func(ctx context.Context) error {
		return s.ops.Stop(ctx, name)
	})
}

// destroyRequest is the server-side confirmation gate. ConfirmName typed
// back is checked HERE, not in the browser, so a scripted client faces the
// same gate as a human. Digest pins what the user was looking at: if the
// box's policy changed since the page loaded, the destroy is refused the
// same way UpdateDigest refuses a replayed approval.
type destroyRequest struct {
	ConfirmName string `json:"confirm_name"`
	Digest      string `json:"digest"`
}

func (s *Server) handleDestroy(w http.ResponseWriter, r *http.Request, name string) {
	var req destroyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON with confirm_name and digest", Kind: "invalid", Source: "daemon"})
		return
	}
	if req.ConfirmName != name {
		writeAPIError(w, http.StatusBadRequest, apiError{
			Error:  "confirm_name does not match the session name",
			Kind:   "invalid",
			Source: "daemon",
			Hint:   "destroying deletes a disk nothing can undelete; type the session's exact name to confirm",
		})
		return
	}
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return
	}
	if req.Digest != info.State.Spec.Digest() {
		writeAPIError(w, http.StatusConflict, apiError{
			Error:  "this box's policy changed since this page loaded",
			Kind:   "invalid",
			Source: "daemon",
			Hint:   "reload and look again before destroying it",
		})
		return
	}
	s.startJob(w, name, "destroy", func(ctx context.Context) error {
		return s.ops.Destroy(ctx, name)
	})
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	job, ok := s.jobs.get(r.PathValue("id"))
	if !ok {
		writeAPIError(w, http.StatusNotFound, apiError{Error: "no such job", Kind: "not_found", Source: "daemon"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// writeLifecycleError maps a synchronous lifecycle failure (the probe)
// onto the API error shape, session error text verbatim.
func writeLifecycleError(w http.ResponseWriter, err error) {
	e := apiError{Error: err.Error(), Kind: "unknown", Source: "daemon"}
	if errors.Is(err, session.ErrNotRunning) {
		e.Kind = "not_running"
		e.Hint = "the box is not running — nothing inside it can be asked anything"
	}
	writeAPIError(w, http.StatusBadGateway, e)
}
