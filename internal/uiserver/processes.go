package uiserver

// M7: manual process control from the UI — start a new managed process,
// restore a recorded one, stop one, restart one. This is the human's own
// hands on the same verbs the CLI (`sandbox process …`) and the MCP server
// already serve, with no agent in the loop.
//
// Scope, stated where it is decided:
//
//   - A managed process is not a grant. It runs the commands that an exec
//     could already run under the session's approved policy — the daemon
//     enforces that policy, not this server. So these routes add reach for
//     the operator, and none for the code in the box.
//   - Autostart stays out of this surface entirely. The form never offers
//     it and the handlers never send ConfirmAutostart, so the daemon's
//     gate (checkAutostart) cannot even be reached from here. Starting a
//     recorded process passes Autostart nil, which keeps whatever the
//     human was asked about — the same *bool contract as the CLI and MCP.
//   - Every route here is a POST behind the CSRF gate, runs as a job (one
//     per session), and exists only on an explicit user action — the same
//     contract as every other daemon route.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"runanywhere/internal/session"
)

// processStartRequest is the "start a process" body. Command may be empty:
// that restores a process the session already recorded, by name — the
// on/off-switch shape, same as the CLI.
type processStartRequest struct {
	Process   string `json:"process"`
	Command   string `json:"command"`
	ReadyPort int    `json:"ready_port"`
}

func (s *Server) handleProcessStart(w http.ResponseWriter, r *http.Request, name string) {
	var req processStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "body must be JSON with process, and optionally command and ready_port", Kind: "invalid", Source: "daemon"})
		return
	}
	req.Process = strings.TrimSpace(req.Process)
	if err := session.ValidateProcessName(req.Process); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "daemon"})
		return
	}
	if req.ReadyPort < 0 || req.ReadyPort > 65535 {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: "ready_port must be a port number", Kind: "invalid", Source: "daemon"})
		return
	}
	info, err := s.ops.Info(name)
	if err != nil {
		writeInfoError(w, name, err)
		return
	}
	command := strings.TrimSpace(req.Command)
	spec := info.State.Spec
	s.startStreamingJob(w, name, "process start", func(ctx context.Context, emit func(string)) error {
		// Reachability is a property of the approved policy, not of the
		// process: only the ports in spec.ForwardPorts reach localhost, and
		// they were forwarded at boot. Say so HERE, where the port is typed,
		// instead of leaving "the server is up but Chrome cannot connect" for
		// the operator to diagnose.
		if req.ReadyPort > 0 && !portForwarded(spec, req.ReadyPort) {
			emit(fmt.Sprintf("note: the approved policy does not forward guest port %d — the process can run, but this machine cannot reach it. Edit the policy to add the port to the forwarded ports, which restarts the box.", req.ReadyPort))
		}
		return s.ops.StartProcess(ctx, name, req.Process, session.ProcessOptions{
			Command:   command,
			ReadyPort: req.ReadyPort,
			// Autostart nil: keep whatever the process was recorded with.
			// ConfirmAutostart is never sent from this surface.
		})
	})
}

// portForwarded reports whether the approved policy forwards a guest port
// to localhost. Forwarding happens once, at boot, from spec.ForwardPorts —
// a process listening on any other port is reachable only inside the guest.
func portForwarded(spec session.Spec, port int) bool {
	for _, p := range spec.ForwardPorts {
		if p == port {
			return true
		}
	}
	return false
}

func (s *Server) handleProcessStop(w http.ResponseWriter, r *http.Request, name string) {
	s.processVerb(w, r, name, "process stop", s.ops.StopProcess)
}

func (s *Server) handleProcessRestart(w http.ResponseWriter, r *http.Request, name string) {
	s.processVerb(w, r, name, "process restart", s.ops.RestartProcess)
}

// processVerb is the shared shape of stop and restart: a validated process
// name from the path, an existence check, then the verb as a job.
func (s *Server) processVerb(w http.ResponseWriter, r *http.Request, name, verb string, fn func(ctx context.Context, name, process string) error) {
	process := r.PathValue("proc")
	if err := session.ValidateProcessName(process); err != nil {
		writeAPIError(w, http.StatusBadRequest, apiError{Error: err.Error(), Kind: "invalid", Source: "daemon"})
		return
	}
	if _, err := s.ops.Info(name); err != nil {
		writeInfoError(w, name, err)
		return
	}
	s.startJob(w, name, verb, func(ctx context.Context) error {
		return fn(ctx, name, process)
	})
}
