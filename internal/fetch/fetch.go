// Package fetch downloads a GitHub repo as a tarball. We deliberately do
// not shell out to git: the end user installs nothing but RunAnywhere, and
// a plain HTTPS download is also easier to audit than a git dependency.
package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// Source identifies a repo to fetch.
type Source struct {
	Owner string
	Repo  string
	// Ref is a branch, tag, or commit. Empty means the default branch.
	Ref string
}

// String returns the canonical short form, e.g. "owner/repo".
func (s Source) String() string {
	if s.Ref != "" {
		return fmt.Sprintf("%s/%s@%s", s.Owner, s.Repo, s.Ref)
	}
	return fmt.Sprintf("%s/%s", s.Owner, s.Repo)
}

var namePartRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ParseSource accepts the forms users actually paste:
//
//	https://github.com/owner/repo
//	https://github.com/owner/repo.git
//	https://github.com/owner/repo/tree/branch
//	github.com/owner/repo
//	owner/repo
func ParseSource(s string) (Source, error) {
	s = strings.TrimSpace(s)
	orig := s
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "www.")
	s = strings.Trim(s, "/")

	parts := strings.Split(s, "/")
	// A dotted first segment is a hostname; only github.com is supported.
	if strings.Contains(parts[0], ".") {
		if parts[0] != "github.com" {
			return Source{}, fmt.Errorf("%q: only github.com repos are supported for now", orig)
		}
		parts = parts[1:]
	}
	if len(parts) < 2 {
		return Source{}, fmt.Errorf("%q doesn't look like a GitHub repo URL (expected github.com/owner/repo)", orig)
	}
	src := Source{
		Owner: parts[0],
		Repo:  strings.TrimSuffix(parts[1], ".git"),
	}
	if len(parts) >= 4 && (parts[2] == "tree" || parts[2] == "commit") {
		src.Ref = strings.Join(parts[3:], "/")
	} else if len(parts) > 2 {
		return Source{}, fmt.Errorf("%q: unsupported GitHub URL path (only /tree/<ref> is understood)", orig)
	}
	if !namePartRe.MatchString(src.Owner) || !namePartRe.MatchString(src.Repo) {
		return Source{}, fmt.Errorf("%q: invalid owner or repo name", orig)
	}
	return src, nil
}

// tarballURL returns the codeload URL for the source. "HEAD" resolves the
// default branch without needing an API call or credentials.
func tarballURL(s Source) string {
	ref := s.Ref
	if ref == "" {
		ref = "HEAD"
	}
	return fmt.Sprintf("https://codeload.github.com/%s/%s/tar.gz/%s",
		url.PathEscape(s.Owner), url.PathEscape(s.Repo), url.PathEscape(ref))
}

// Download fetches the repo into destDir, which is replaced if it exists
// so every run starts from a clean checkout.
func Download(ctx context.Context, src Source, destDir string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tarballURL(src), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "runanywhere")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", src, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return fmt.Errorf("%s not found on GitHub (private repos aren't supported yet)", src)
	default:
		return fmt.Errorf("downloading %s: GitHub returned %s", src, resp.Status)
	}

	if err := os.RemoveAll(destDir); err != nil {
		return err
	}
	if err := extractTarGz(resp.Body, destDir); err != nil {
		os.RemoveAll(destDir)
		return fmt.Errorf("extracting %s: %w", src, err)
	}
	return nil
}
