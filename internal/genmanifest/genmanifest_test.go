package genmanifest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodManifest = `# Demo App

A demo web app.

## Requirements
- runtime: python 3.12, managed with uv
- install: uv sync
- secrets:
  - ANTHROPIC_API_KEY (required) — get one at console.anthropic.com
- network: api.anthropic.com
- data: jobs/

## Run
uv run uvicorn app.server:app --port 8000
open: http://localhost:8000
`

// fakeCompleter returns canned responses in order and records prompts.
type fakeCompleter struct {
	responses []string
	prompts   []string
}

func (f *fakeCompleter) Complete(ctx context.Context, system, user string) (string, error) {
	f.prompts = append(f.prompts, user)
	if len(f.responses) == 0 {
		return "", errors.New("fake: out of responses")
	}
	r := f.responses[0]
	f.responses = f.responses[1:]
	return r, nil
}

func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGenerateFirstTry(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"README.md":      "# Demo\nA FastAPI app. Run with uvicorn on port 8000.",
		"pyproject.toml": "[project]\nname = \"demo\"",
	})
	fake := &fakeCompleter{responses: []string{goodManifest}}

	got, err := Generate(context.Background(), dir, fake)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "# Demo App") || !strings.Contains(got, "open: http://localhost:8000") {
		t.Errorf("unexpected manifest:\n%s", got)
	}
	if len(fake.prompts) != 1 {
		t.Errorf("want 1 attempt, got %d", len(fake.prompts))
	}
	// The prompt must carry the repo's own docs and dependency files.
	if !strings.Contains(fake.prompts[0], "A FastAPI app") || !strings.Contains(fake.prompts[0], "pyproject.toml") {
		t.Errorf("prompt missing repo context:\n%s", fake.prompts[0])
	}
}

func TestGenerateStripsFence(t *testing.T) {
	dir := writeRepo(t, map[string]string{"README.md": "# Demo"})
	fake := &fakeCompleter{responses: []string{"Here is the manifest:\n\n```markdown\n" + goodManifest + "```\n"}}

	got, err := Generate(context.Background(), dir, fake)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "```") || strings.Contains(got, "Here is the manifest") {
		t.Errorf("fence/prose not stripped:\n%s", got)
	}
	if !strings.HasPrefix(got, "# Demo App") {
		t.Errorf("manifest should start at H1:\n%s", got)
	}
}

func TestGenerateRetriesWithValidationFeedback(t *testing.T) {
	dir := writeRepo(t, map[string]string{"README.md": "# Demo"})
	// First draft is missing the open: URL; second is valid.
	bad := strings.Replace(goodManifest, "open: http://localhost:8000\n", "", 1)
	fake := &fakeCompleter{responses: []string{bad, goodManifest}}

	got, err := Generate(context.Background(), dir, fake)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "open: http://localhost:8000") {
		t.Errorf("expected the corrected manifest, got:\n%s", got)
	}
	if len(fake.prompts) != 2 {
		t.Fatalf("want 2 attempts, got %d", len(fake.prompts))
	}
	// Second prompt must include the failed draft and the validation error.
	if !strings.Contains(fake.prompts[1], "failed validation") || !strings.Contains(fake.prompts[1], "open:") {
		t.Errorf("retry prompt missing feedback:\n%s", fake.prompts[1])
	}
}

func TestGenerateGivesUpAfterMaxAttempts(t *testing.T) {
	dir := writeRepo(t, map[string]string{"README.md": "# Demo"})
	fake := &fakeCompleter{responses: []string{"not a manifest", "still not", "nope"}}

	_, err := Generate(context.Background(), dir, fake)
	if err == nil {
		t.Fatal("want error for persistently invalid output")
	}
	if len(fake.prompts) != maxAttempts {
		t.Errorf("want %d attempts, got %d", maxAttempts, len(fake.prompts))
	}
}

func TestGenerateNotAWebApp(t *testing.T) {
	dir := writeRepo(t, map[string]string{"README.md": "# A CLI tool"})
	fake := &fakeCompleter{responses: []string{"NOT-A-WEB-APP: this is a command-line tool with no server"}}

	_, err := Generate(context.Background(), dir, fake)
	if err == nil || !strings.Contains(err.Error(), "command-line tool") {
		t.Fatalf("want not-a-web-app error, got %v", err)
	}
	if len(fake.prompts) != 1 {
		t.Errorf("should not retry after NOT-A-WEB-APP, got %d attempts", len(fake.prompts))
	}
}

func TestGenerateRequiresDocs(t *testing.T) {
	dir := writeRepo(t, map[string]string{"main.py": "print('hi')"})
	_, err := Generate(context.Background(), dir, &fakeCompleter{})
	if err == nil || !strings.Contains(err.Error(), "README") {
		t.Fatalf("want missing-docs error, got %v", err)
	}
}

func TestPromptReturnsFormatSpecAndContext(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"README.md":      "# Demo\nA FastAPI app served with uvicorn on port 8000.",
		"pyproject.toml": "[project]\nname = \"demo\"",
	})
	system, user, err := Prompt(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The keyless prompt must carry the same format spec the API path uses...
	if system != systemPrompt {
		t.Errorf("system prompt should be the shared format spec")
	}
	if !strings.Contains(system, "## Run") || !strings.Contains(system, "NOT-A-WEB-APP") {
		t.Errorf("system prompt missing format rules:\n%s", system)
	}
	// ...and the repo's own docs and dependency files as context.
	if !strings.Contains(user, "A FastAPI app") || !strings.Contains(user, "pyproject.toml") {
		t.Errorf("user prompt missing repo context:\n%s", user)
	}
}

func TestPromptRequiresDocs(t *testing.T) {
	dir := writeRepo(t, map[string]string{"main.py": "print('hi')"})
	if _, _, err := Prompt(dir); err == nil || !strings.Contains(err.Error(), "README") {
		t.Fatalf("want missing-docs error, got %v", err)
	}
}

func TestCollectContextSkipsJunkDirs(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"README.md":               "# Demo",
		"app/server.py":           "",
		"node_modules/x/index.js": "",
		".git/objects/aa/bb":      "",
		"a/b/c/d/too-deep.txt":    "",
		".env.example":            "ANTHROPIC_API_KEY=\nOPTIONAL_FLAG=",
	})
	rc, err := collectContext(dir)
	if err != nil {
		t.Fatal(err)
	}
	listing := strings.Join(rc.listing, "\n")
	if strings.Contains(listing, "node_modules") || strings.Contains(listing, ".git/") {
		t.Errorf("junk dirs in listing:\n%s", listing)
	}
	if strings.Contains(listing, "too-deep") {
		t.Errorf("depth cap not applied:\n%s", listing)
	}
	if !strings.Contains(listing, "app/server.py") {
		t.Errorf("expected source file in listing:\n%s", listing)
	}
	if _, ok := rc.files[".env.example"]; !ok {
		t.Error(".env.example should be read for secrets inference")
	}
}
