package uiserver

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"runanywhere/internal/approval/queue"
	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
)

// sessions is the slice of internal/session the UI server is allowed to
// touch. The method set IS the scope discipline, type-enforced rather than
// a matter of vigilance: there is no Exec, no WriteFile, no ReadFile, and
// no Start here, and TestNoExecOrFileRoutes pins the route list to match.
// M3 adds the lifecycle verbs; M4 adds Update — one deliberate method at a
// time, each with its own review.
//
// Everything in the read set is answered from disk: state files, the log
// file, and the daemon's flock. No method here dials a session's socket,
// which is what lets the UI poll freely without resetting idle timers.
type sessions interface {
	// List enumerates every session under the root — disk only.
	List() ([]session.Info, error)
	// Info is List for one name — disk only.
	Info(name string) (session.Info, error)
	// Logs tails the session log — disk only, readable for a stopped box.
	Logs(name string, lines int) (string, error)
	// DiskBytes is a persistent environment's on-host footprint.
	DiskBytes(name string) int64

	// The lifecycle verbs. Every one of them contacts the box (or boots
	// it), so every one runs only on an explicit user action — never from
	// the poller. The route table in docs/uiserver.md is the contract.

	// Ping asks the daemon for its state — the "check live status" probe.
	Ping(name string) (*session.State, error)
	// ListProcesses asks the guest which managed processes are up.
	ListProcesses(ctx context.Context, name string) ([]session.ProcessStatus, error)
	// Pause suspends the guest; it waits behind any exec in flight.
	Pause(name string) (*session.State, error)
	// Resume brings a paused or stopped environment back.
	Resume(ctx context.Context, name string) (*session.State, error)
	// Stop stops a session: an ephemeral one is removed, a persistent one
	// parks with its disk kept.
	Stop(ctx context.Context, name string) error
	// Destroy is the only operation in RunAnywhere that deletes a durable
	// disk. The route behind it carries its own server-side confirmation.
	Destroy(ctx context.Context, name string) error

	// Update is M4's one deliberate addition: re-approve a box under a new
	// policy and restart it under that policy, via session.Update — the
	// only caller allowed to re-bind a durable disk to a new digest.
	Update(ctx context.Context, spec session.Spec) (*session.State, error)

	// Create is M8's: boot a NEW session under a policy the human composed
	// AND approved in this window — the GUI face of the CLI's interactive
	// `sandbox start`. It carries the same obligation as Update: the
	// summary is Spec.Render() verbatim, and the digest is recomputed
	// server-side from the spec that will actually boot. See create.go.
	// Progress receives the boot log, which the job streams to the browser.
	Create(ctx context.Context, spec session.Spec, progress io.Writer) error

	// The managed-process verbs — M7's deliberate additions, so the human
	// can run a process without an agent in the loop. A managed process is
	// not a grant: it runs what the session's approved policy already
	// permits, with a name, a log, and an off switch. Note what is absent:
	// there is still no Exec and no file method, and nothing here can arm
	// autostart — the UI never sends ConfirmAutostart, so the daemon's
	// gate cannot even be reached from this surface.

	// StartProcess launches a process, or restores a recorded one by name
	// when opts.Command is empty.
	StartProcess(ctx context.Context, name, process string, opts session.ProcessOptions) error
	// StopProcess takes a managed process down, deliberately.
	StopProcess(ctx context.Context, name, process string) error
	// RestartProcess stops and starts one as a single op — the apply step
	// after the code or the record changed.
	RestartProcess(ctx context.Context, name, process string) error
}

// diskOps is the real seam, rooted at the session state root. The name is
// the read half's contract; the lifecycle half dials sockets and says so.
type diskOps struct{ root string }

func (d diskOps) List() ([]session.Info, error)          { return session.List(d.root) }
func (d diskOps) Info(name string) (session.Info, error) { return session.InfoFor(d.root, name) }
func (d diskOps) Logs(name string, lines int) (string, error) {
	return session.Logs(d.root, name, lines)
}
func (d diskOps) DiskBytes(name string) int64 { return session.DiskBytes(d.root, name) }

func (d diskOps) Ping(name string) (*session.State, error) { return session.Ping(d.root, name) }
func (d diskOps) ListProcesses(ctx context.Context, name string) ([]session.ProcessStatus, error) {
	return session.ListProcesses(ctx, d.root, name)
}
func (d diskOps) Pause(name string) (*session.State, error) { return session.Pause(d.root, name) }
func (d diskOps) Resume(ctx context.Context, name string) (*session.State, error) {
	return session.Resume(ctx, session.ResumeOptions{
		Root:  d.root,
		Name:  name,
		Store: secrets.NewStore(),
		// Progress lines land in the job, not a terminal; the daemon's own
		// log keeps the durable record.
		Progress: io.Discard,
	})
}
func (d diskOps) Stop(ctx context.Context, name string) error { return session.Stop(ctx, d.root, name) }
func (d diskOps) Destroy(ctx context.Context, name string) error {
	return session.Destroy(ctx, d.root, name)
}
func (d diskOps) StartProcess(ctx context.Context, name, process string, opts session.ProcessOptions) error {
	_, err := session.StartProcess(ctx, d.root, name, process, opts)
	return err
}
func (d diskOps) StopProcess(ctx context.Context, name, process string) error {
	_, err := session.StopProcess(ctx, d.root, name, process)
	return err
}
func (d diskOps) RestartProcess(ctx context.Context, name, process string) error {
	_, err := session.RestartProcess(ctx, d.root, name, process)
	return err
}
func (d diskOps) Update(ctx context.Context, spec session.Spec) (*session.State, error) {
	// A boot resolves secrets afresh, and the new policy may name
	// different ones than the old.
	secretValues, err := session.ResolveSecrets(secrets.NewStore(), spec.AppID(), spec.EffectiveSecretNames())
	if err != nil {
		return nil, err
	}
	return session.Update(ctx, session.UpdateOptions{
		Root:         d.root,
		Spec:         spec,
		SecretValues: secretValues,
		Progress:     io.Discard,
	})
}

func (d diskOps) Create(ctx context.Context, spec session.Spec, progress io.Writer) error {
	secretValues, err := session.ResolveSecrets(secrets.NewStore(), spec.AppID(), spec.EffectiveSecretNames())
	if err != nil {
		return err
	}
	// On a machine with approval.require_gui set, session.Start demands a
	// queue record for anything above zero-grant. This window IS what that
	// setting asks for — the policy was composed here and its rendered
	// summary was approved here — so the record is filed and decided from
	// this surface and then spent by the start below. It is not a way
	// around the gate: one human action produces both halves, and the
	// record is what makes a GUI-composed start as auditable afterwards as
	// an agent-raised one.
	if !spec.ZeroGrant() && queue.RequireGUI() {
		if err := recordGUIApproval(spec); err != nil {
			return err
		}
	}
	_, err = session.Start(ctx, session.StartOptions{
		Root:         d.root,
		Spec:         spec,
		SecretValues: secretValues,
		Progress:     progress,
		// The human approved this exact rendering in this window one
		// request ago — the GUI counterpart of the CLI's TTY y/N, which
		// likewise passes the spec's own digest. What keeps it a ceremony
		// rather than a rubber stamp is upstream: handleCreate recomputes
		// this digest from the submitted spec and refuses anything but the
		// policy the preview displayed.
		Approved: spec.Digest(),
	})
	return err
}

// recordGUIApproval files the human's yes as a durable queue record and
// decides it, so a start composed in this window leaves the same evidence
// an agent-raised one does. Honest about what it is: a record is evidence
// of human presence, never proof — this uid can write one either way.
func recordGUIApproval(spec session.Spec) error {
	store, err := queue.Open("")
	if err != nil {
		return err
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	rec, err := store.Request(queue.KindStart, raw, spec.Digest(), spec.Render(), queue.Requester{
		PID: os.Getpid(),
		// Self-reported, like every requester field — and true here.
		Client: "runanywhere ui (composed in the window)",
	})
	if err != nil {
		return err
	}
	_, err = store.Decide(rec.ID, true, "gui", "")
	return err
}
