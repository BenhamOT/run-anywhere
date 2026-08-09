package uiserver

import (
	"context"
	"io"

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
