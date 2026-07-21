package genmanifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func TestPromptReturnsFormatSpecAndContext(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"README.md":      "# Demo\nA FastAPI app served with uvicorn on port 8000.",
		"pyproject.toml": "[project]\nname = \"demo\"",
	})
	system, user, err := Prompt(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The keyless prompt must carry the format spec the drafting agent uses...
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
