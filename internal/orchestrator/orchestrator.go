// Package orchestrator executes a plan against a sandbox backend: create
// the instance, run install steps (registry network), start the server
// (manifest network), forward the port. It is backend-agnostic and fully
// testable with the sandboxtest fake.
package orchestrator

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"time"

	"runanywhere/internal/plan"
	"runanywhere/internal/sandbox"
)

// GuestAppDir is where the repo is mounted inside every sandbox.
const GuestAppDir = "/app"

// Options configures one execution.
type Options struct {
	Backend sandbox.Backend
	// RepoDir is the host path of the fetched repo.
	RepoDir string
	// DataRoot is the per-app host folder that backs the manifest's
	// data dirs. Created on demand; survives sandbox teardown.
	DataRoot string
	// SecretValues maps secret names to user-provided values. Injected
	// as env vars into the sandbox only — never written to disk.
	SecretValues map[string]string
	// Stdout and Stderr receive build/serve output for progress UX.
	Stdout io.Writer
	Stderr io.Writer
}

// Running is a live app: installed, serving, port forwarded.
type Running struct {
	// URL is the plan's open URL rewritten to the forwarded host
	// address — this is what the browser should open.
	URL string

	instance sandbox.Instance
	hostAddr string
	serveErr error
	done     chan struct{}
}

// Run executes the plan. On success the app's server is running in the
// background; call Wait to block on it and Close to tear everything down.
func Run(ctx context.Context, p *plan.Plan, opts Options) (*Running, error) {
	if err := opts.Backend.Available(ctx); err != nil {
		return nil, err
	}
	if len(p.RunCommands) == 0 {
		return nil, fmt.Errorf("plan for %s has no run commands", p.AppName)
	}

	spec, err := buildSpec(p, opts)
	if err != nil {
		return nil, err
	}
	inst, err := opts.Backend.Create(ctx, spec)
	if err != nil {
		return nil, err
	}

	fail := func(err error) (*Running, error) {
		inst.Close(context.WithoutCancel(ctx))
		return nil, err
	}

	// Toolchain + install both need registry access; run steps don't.
	buildSteps := append(append([]string{}, p.ToolchainSteps...), p.InstallSteps...)
	for i, step := range buildSteps {
		fmt.Fprintf(opts.Stdout, "Installing… (step %d of %d) $ %s\n", i+1, len(buildSteps), step)
		code, err := inst.Exec(ctx, sandbox.Command{
			Shell:           step,
			AllowRegistries: true,
			Stdout:          opts.Stdout,
			Stderr:          opts.Stderr,
		})
		if err != nil {
			return fail(fmt.Errorf("install step %q: %w", step, err))
		}
		if code != 0 {
			return fail(fmt.Errorf("install step %q exited with status %d", step, code))
		}
	}

	// All run commands before the last are setup (migrations, builds);
	// the last stays in the foreground as the server.
	setup, server := p.RunCommands[:len(p.RunCommands)-1], p.RunCommands[len(p.RunCommands)-1]
	for _, step := range setup {
		code, err := inst.Exec(ctx, sandbox.Command{Shell: step, Stdout: opts.Stdout, Stderr: opts.Stderr})
		if err != nil {
			return fail(fmt.Errorf("run step %q: %w", step, err))
		}
		if code != 0 {
			return fail(fmt.Errorf("run step %q exited with status %d", step, code))
		}
	}

	hostAddr, err := inst.ForwardPort(ctx, p.Port)
	if err != nil {
		return fail(fmt.Errorf("forwarding port %d: %w", p.Port, err))
	}
	openURL, err := rewriteHost(p.OpenURL, hostAddr)
	if err != nil {
		return fail(err)
	}

	r := &Running{URL: openURL, instance: inst, hostAddr: hostAddr, done: make(chan struct{})}
	go func() {
		code, err := inst.Exec(ctx, sandbox.Command{Shell: server, Stdout: opts.Stdout, Stderr: opts.Stderr})
		if err == nil && code != 0 {
			err = fmt.Errorf("server %q exited with status %d", server, code)
		}
		r.serveErr = err
		close(r.done)
	}()
	return r, nil
}

// WaitReady blocks until the app accepts a TCP connection on the
// forwarded port (the moment it's safe to open the browser), the server
// exits early, or ctx is canceled. The run phase does sandbox setup
// (network lockdown) before the server command starts, so readiness can
// lag "port forwarded" by several seconds.
func (r *Running) WaitReady(ctx context.Context) error {
	for {
		select {
		case <-r.done:
			return r.serveErr // early exit: err, or nil for instant clean exit
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		conn, err := net.DialTimeout("tcp", r.hostAddr, time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
	}
}

// Wait blocks until the server exits or ctx is canceled.
func (r *Running) Wait(ctx context.Context) error {
	select {
	case <-r.done:
		return r.serveErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close tears the sandbox down; persisted data dirs survive on the host.
func (r *Running) Close(ctx context.Context) error {
	return r.instance.Close(ctx)
}

func buildSpec(p *plan.Plan, opts Options) (sandbox.Spec, error) {
	env := make(map[string]string, len(opts.SecretValues))
	for _, s := range p.Secrets {
		v, ok := opts.SecretValues[s.Name]
		if !ok || v == "" {
			if s.Required {
				return sandbox.Spec{}, fmt.Errorf("missing value for required secret %s", s.Name)
			}
			continue
		}
		env[s.Name] = v
	}

	var mounts []sandbox.Mount
	for _, d := range p.DataDirs {
		rel := path.Clean(d)
		host := filepath.Join(opts.DataRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(host, 0o755); err != nil {
			return sandbox.Spec{}, fmt.Errorf("creating data folder %s: %w", host, err)
		}
		// The mountpoint must exist inside the repo checkout so the
		// guest can mount the data share over it after mounting /app.
		if err := os.MkdirAll(filepath.Join(opts.RepoDir, filepath.FromSlash(rel)), 0o755); err != nil {
			return sandbox.Spec{}, err
		}
		mounts = append(mounts, sandbox.Mount{
			HostPath:  host,
			GuestPath: path.Join(GuestAppDir, rel),
		})
	}

	return sandbox.Spec{
		AppName:    p.AppName,
		RepoDir:    opts.RepoDir,
		DataMounts: mounts,
		Env:        env,
		ExpandEnv:  p.ToolchainEnv,
		Network: sandbox.NetworkPolicy{
			AllowHosts: p.Network.AllowHosts,
		},
	}, nil
}

func rewriteHost(rawURL, hostAddr string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.Host = hostAddr
	return u.String(), nil
}
