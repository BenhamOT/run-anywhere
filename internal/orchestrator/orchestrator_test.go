package orchestrator

import (
	"context"
	"io"
	"strings"
	"testing"

	"runanywhere/internal/manifest"
	"runanywhere/internal/plan"
	"runanywhere/internal/sandbox/sandboxtest"
)

func referencePlan(t *testing.T) *plan.Plan {
	t.Helper()
	m, err := manifest.ParseFile("../manifest/testdata/reference.md")
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Build(m)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRunReference drives the full orchestration of the canonical app
// against the fake backend: install with registry access, serve without,
// port forwarded, URL rewritten, teardown on Close.
func TestRunReference(t *testing.T) {
	p := referencePlan(t)
	fake := sandboxtest.New()
	ctx := context.Background()

	running, err := Run(ctx, p, Options{
		Backend:      fake,
		RepoDir:      t.TempDir(),
		DataRoot:     t.TempDir(),
		SecretValues: map[string]string{"ANTHROPIC_API_KEY": "sk-test"},
		Stdout:       io.Discard,
		Stderr:       io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}

	if running.URL != "http://127.0.0.1:8000" {
		t.Errorf("URL = %q, want the forwarded host address", running.URL)
	}

	if err := running.Wait(ctx); err != nil {
		t.Errorf("Wait: %v", err)
	}
	if err := running.Close(ctx); err != nil {
		t.Errorf("Close: %v", err)
	}

	if len(fake.Created) != 1 {
		t.Fatalf("Created = %d specs, want 1", len(fake.Created))
	}
	spec := fake.Created[0]
	if spec.Env["ANTHROPIC_API_KEY"] != "sk-test" {
		t.Errorf("secret not injected into spec env: %v", spec.Env)
	}
	if len(spec.DataMounts) != 1 || spec.DataMounts[0].GuestPath != "/app/jobs" {
		t.Errorf("DataMounts = %+v, want jobs/ mounted at /app/jobs", spec.DataMounts)
	}
	if len(spec.Network.AllowHosts) != 1 || spec.Network.AllowHosts[0] != "api.anthropic.com" {
		t.Errorf("Network = %+v", spec.Network)
	}

	if len(fake.Execs) != 3 {
		t.Fatalf("Execs = %d, want toolchain + install + serve", len(fake.Execs))
	}
	toolchain, install, serve := fake.Execs[0], fake.Execs[1], fake.Execs[2]
	if !strings.Contains(toolchain.Shell, "astral.sh/uv/install.sh") || !toolchain.AllowRegistries {
		t.Errorf("toolchain exec = %+v, want uv bootstrap with registry access", toolchain)
	}
	if install.Shell != "uv sync" || !install.AllowRegistries {
		t.Errorf("install exec = %+v, want `uv sync` with registry access", install)
	}
	if !strings.HasPrefix(serve.Shell, "uv run uvicorn") || serve.AllowRegistries {
		t.Errorf("serve exec = %+v, want uvicorn without registry access", serve)
	}

	if fake.Closed != 1 {
		t.Errorf("Closed = %d, want 1", fake.Closed)
	}
}

func TestRunFailsOnInstallError(t *testing.T) {
	p := referencePlan(t)
	fake := sandboxtest.New()
	fake.ExecResults = map[string]int{"uv sync": 1}

	_, err := Run(context.Background(), p, Options{
		Backend:      fake,
		RepoDir:      t.TempDir(),
		DataRoot:     t.TempDir(),
		SecretValues: map[string]string{"ANTHROPIC_API_KEY": "sk-test"},
		Stdout:       io.Discard,
		Stderr:       io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "uv sync") {
		t.Fatalf("err = %v, want install failure mentioning the step", err)
	}
	if fake.Closed != 1 {
		t.Errorf("sandbox not torn down after failure; Closed = %d", fake.Closed)
	}
}

func TestRunRequiresRequiredSecrets(t *testing.T) {
	p := referencePlan(t)
	_, err := Run(context.Background(), p, Options{
		Backend:  sandboxtest.New(),
		RepoDir:  t.TempDir(),
		DataRoot: t.TempDir(),
		Stdout:   io.Discard,
		Stderr:   io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "ANTHROPIC_API_KEY") {
		t.Fatalf("err = %v, want missing-secret error", err)
	}
}
