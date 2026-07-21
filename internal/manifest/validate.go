package manifest

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// ValidationError aggregates every problem found so authors can fix a
// manifest in one pass instead of replaying errors one at a time.
type ValidationError struct {
	Issues []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("invalid manifest:\n  - %s", strings.Join(e.Issues, "\n  - "))
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Validate checks that a parsed manifest is complete enough for the
// deterministic executor. It returns *ValidationError or nil.
func (m *Manifest) Validate() error {
	var issues []string
	add := func(format string, args ...any) {
		issues = append(issues, fmt.Sprintf(format, args...))
	}

	if m.Name == "" {
		add("missing app name (H1 heading)")
	}
	if m.Runtime.Language == "" {
		add("missing `runtime:` entry in Requirements")
	}
	if len(m.Run) == 0 {
		add("missing Run section with a serve command")
	}
	if m.OpenURL == "" {
		add("missing `open:` URL in the Run section (v1 targets web apps)")
	} else if u, err := url.Parse(m.OpenURL); err != nil || u.Scheme == "" || u.Host == "" {
		add("`open:` value %q is not an absolute URL", m.OpenURL)
	}

	for _, s := range m.Secrets {
		if !envNameRe.MatchString(s.Name) {
			add("secret %q is not a valid environment variable name", s.Name)
		}
	}
	for _, d := range m.Data {
		clean := path.Clean(strings.TrimSuffix(d, "/"))
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
			add("data path %q must be relative to the repo root and stay inside it", d)
		}
	}
	for _, h := range m.Network {
		if strings.Contains(h, "://") || strings.ContainsAny(h, "/ ") {
			add("network entry %q must be a bare hostname (e.g. api.example.com)", h)
		}
	}

	if len(issues) > 0 {
		return &ValidationError{Issues: issues}
	}
	return nil
}
