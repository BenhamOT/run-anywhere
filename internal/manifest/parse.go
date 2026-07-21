package manifest

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Filename is the manifest file RunAnywhere looks for at a repo root.
const Filename = "runanywhere.md"

// Load reads and parses dir/runanywhere.md.
func Load(dir string) (*Manifest, error) {
	return ParseFile(filepath.Join(dir, Filename))
}

// ParseFile reads and parses the manifest at path.
func ParseFile(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

var h1Re = regexp.MustCompile(`^#\s+(.*)$`)

// Parse parses a runanywhere.md document. Unknown sections and unknown
// requirement keys are ignored so v2 additions don't break v1 parsers.
func Parse(r io.Reader) (*Manifest, error) {
	m := &Manifest{}
	section := "" // lowercased current H2 name; "" = preamble
	curKey := ""  // current requirements key, for nested/continuation lines
	var desc []string

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)

		// Tolerate manifests copy-pasted with code fences around them.
		if strings.HasPrefix(trimmed, "```") {
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			section = strings.ToLower(strings.TrimSpace(trimmed[3:]))
			curKey = ""
			continue
		}
		if mm := h1Re.FindStringSubmatch(trimmed); mm != nil && !strings.HasPrefix(trimmed, "##") {
			if m.Name == "" {
				m.Name = strings.TrimSpace(mm[1])
			}
			continue
		}

		switch section {
		case "":
			if trimmed != "" {
				desc = append(desc, trimmed)
			}
		case "requirements":
			if err := parseRequirementLine(m, line, trimmed, &curKey); err != nil {
				return nil, err
			}
		case "run":
			if trimmed == "" {
				continue
			}
			if v, ok := cutPrefixFold(trimmed, "open:"); ok {
				m.OpenURL = stripComment(v)
			} else {
				m.Run = append(m.Run, stripComment(trimmed))
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	m.Description = strings.Join(desc, " ")
	return m, nil
}

func parseRequirementLine(m *Manifest, line, trimmed string, curKey *string) error {
	if trimmed == "" {
		return nil
	}
	indent := len(line) - len(strings.TrimLeft(line, " \t"))
	isBullet := strings.HasPrefix(trimmed, "- ")

	switch {
	case isBullet && indent == 0:
		key, value, found := strings.Cut(trimmed[2:], ":")
		if !found {
			return fmt.Errorf("requirements: bullet %q is not a `key: value` entry", trimmed)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = stripComment(value)
		*curKey = key
		switch key {
		case "runtime":
			m.Runtime = parseRuntime(value)
		case "install":
			if value != "" {
				m.Install = append(m.Install, value)
			}
		case "secrets":
			if value != "" {
				m.Secrets = append(m.Secrets, parseSecret(value))
			}
		case "network":
			m.Network = append(m.Network, splitList(value)...)
		case "data":
			m.Data = append(m.Data, splitList(value)...)
		default:
			// Unknown key: ignore (forward compatibility).
		}

	case isBullet && indent > 0:
		value := stripComment(trimmed[2:])
		switch *curKey {
		case "secrets":
			m.Secrets = append(m.Secrets, parseSecret(value))
		case "install":
			m.Install = append(m.Install, value)
		case "network":
			m.Network = append(m.Network, splitList(value)...)
		case "data":
			m.Data = append(m.Data, splitList(value)...)
		}

	case indent > 0:
		// Continuation of the previous entry (wrapped long line).
		value := stripComment(trimmed)
		switch *curKey {
		case "secrets":
			if n := len(m.Secrets); n > 0 {
				m.Secrets[n-1].Description = joinSpace(m.Secrets[n-1].Description, value)
			}
		case "install":
			if n := len(m.Install); n > 0 {
				m.Install[n-1] = joinSpace(m.Install[n-1], value)
			}
		}
	}
	return nil
}

var secretRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\((required|optional)\))?\s*(?:[—–-]+\s*)?(.*)$`)

func parseSecret(s string) Secret {
	mm := secretRe.FindStringSubmatch(s)
	if mm == nil {
		// Keep the raw text as the name; validation will flag it.
		return Secret{Name: s, Required: true}
	}
	return Secret{
		Name:        mm[1],
		Required:    mm[2] != "optional",
		Description: strings.TrimSpace(mm[3]),
	}
}

func parseRuntime(s string) Runtime {
	rt := Runtime{Raw: s}
	parts := strings.Split(s, ",")
	head := strings.Fields(parts[0])
	if len(head) > 0 {
		rt.Language = strings.ToLower(head[0])
	}
	if len(head) > 1 {
		rt.Version = head[1]
	}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if rest, ok := cutPrefixFold(p, "managed with "); ok {
			rt.Manager = strings.TrimSpace(rest)
		}
	}
	return rt
}

// stripComment removes a trailing `# ...` comment. The `#` only counts as a
// comment when it starts the value or follows whitespace, so fragments like
// URLs containing `#` survive.
func stripComment(s string) string {
	for i, r := range s {
		if r != '#' {
			continue
		}
		if i == 0 {
			return ""
		}
		if prev, _ := lastRune(s[:i]); unicode.IsSpace(prev) {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func lastRune(s string) (rune, bool) {
	var r rune
	ok := false
	for _, c := range s {
		r, ok = c, true
	}
	return r, ok
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func joinSpace(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " " + b
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return strings.TrimSpace(s[len(prefix):]), true
	}
	return s, false
}
