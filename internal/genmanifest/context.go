package genmanifest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// repoContext is everything shown to the model about a repo.
type repoContext struct {
	// files maps a repo-relative path to its (capped) content, for the
	// documentation and dependency files worth reading in full.
	files map[string]string
	// listing is the capped file-tree listing.
	listing []string
}

// docFiles are read for what the app *is*; at least one must exist.
var docFiles = []string{"README.md", "readme.md", "README.rst", "README.txt", "CLAUDE.md"}

// depFiles are read for how the app is built and run. Lockfiles are
// deliberately listed here only when they're small enough to be useful;
// big machine-generated ones show up in the listing instead.
var depFiles = []string{
	"pyproject.toml", "requirements.txt", "setup.py", "Pipfile", ".python-version",
	"package.json", ".nvmrc",
	"go.mod", "Cargo.toml", "Gemfile", "composer.json",
	"Procfile", "Makefile", "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
	".env.example", ".env.sample", ".env.template",
}

const (
	maxDocBytes  = 32 * 1024
	maxDepBytes  = 16 * 1024
	maxListing   = 250
	maxTreeDepth = 3
)

// skipDirs are never listed or descended into.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true,
	"__pycache__": true, ".mypy_cache": true, ".pytest_cache": true,
	"dist": true, "build": true, "target": true, ".next": true, ".idea": true,
}

func collectContext(dir string) (*repoContext, error) {
	rc := &repoContext{files: map[string]string{}}

	haveDoc := false
	for _, name := range docFiles {
		if content, ok := readCapped(filepath.Join(dir, name), maxDocBytes); ok {
			rc.files[name] = content
			haveDoc = true
		}
	}
	if !haveDoc {
		return nil, fmt.Errorf("no README.md or CLAUDE.md found — nothing to infer a manifest from")
	}
	for _, name := range depFiles {
		if content, ok := readCapped(filepath.Join(dir, name), maxDepBytes); ok {
			rc.files[name] = content
		}
	}

	rc.listing = listTree(dir)
	return rc, nil
}

// prompt renders the context as the user turn of the generation request.
func (rc *repoContext) prompt() string {
	var b strings.Builder
	b.WriteString("Repository file listing:\n\n")
	for _, entry := range rc.listing {
		b.WriteString(entry)
		b.WriteByte('\n')
	}

	names := make([]string, 0, len(rc.files))
	for name := range rc.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "\n--- %s ---\n%s\n", name, rc.files[name])
	}
	b.WriteString("\nWrite the runanywhere.md manifest for this repository.")
	return b.String()
}

// readCapped returns up to limit bytes of the file, and whether it exists
// as a regular file. Truncation is marked so the model knows.
func readCapped(path string, limit int) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	if len(data) > limit {
		return string(data[:limit]) + "\n[truncated]", true
	}
	return string(data), true
}

// listTree returns a depth- and count-capped listing of repo paths,
// directories suffixed with "/".
func listTree(dir string) []string {
	var out []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil || rel == "." {
			return nil
		}
		if d.IsDir() && skipDirs[d.Name()] {
			return fs.SkipDir
		}
		depth := strings.Count(rel, string(filepath.Separator))
		if depth >= maxTreeDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if len(out) >= maxListing {
			out = append(out, "[listing truncated]")
			return fs.SkipAll
		}
		entry := filepath.ToSlash(rel)
		if d.IsDir() {
			entry += "/"
		}
		out = append(out, entry)
		return nil
	})
	return out
}
