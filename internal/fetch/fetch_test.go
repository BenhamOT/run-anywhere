package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSource(t *testing.T) {
	cases := []struct {
		in   string
		want Source
	}{
		{"https://github.com/acme/app", Source{Owner: "acme", Repo: "app"}},
		{"https://github.com/acme/app.git", Source{Owner: "acme", Repo: "app"}},
		{"https://github.com/acme/app/tree/dev", Source{Owner: "acme", Repo: "app", Ref: "dev"}},
		{"https://github.com/acme/app/tree/feat/x", Source{Owner: "acme", Repo: "app", Ref: "feat/x"}},
		{"github.com/acme/app", Source{Owner: "acme", Repo: "app"}},
		{"acme/app", Source{Owner: "acme", Repo: "app"}},
	}
	for _, c := range cases {
		got, err := ParseSource(c.in)
		if err != nil {
			t.Errorf("ParseSource(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseSource(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}

	for _, bad := range []string{"", "justonepart", "https://gitlab.com/x", "acme/app/pulls/1"} {
		if _, err := ParseSource(bad); err == nil {
			t.Errorf("ParseSource(%q): want error", bad)
		}
	}
}

type entry struct {
	name     string
	body     string
	typeflag byte
	linkname string
	mode     int64
}

func makeTarGz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Linkname: e.linkname,
			Mode:     mode,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestExtractStripsGitHubWrapper checks the "<repo>-<ref>/" top directory
// GitHub adds is removed and file contents plus exec bits survive.
func TestExtractStripsGitHubWrapper(t *testing.T) {
	data := makeTarGz(t, []entry{
		{name: "app-main/", typeflag: tar.TypeDir},
		{name: "app-main/runanywhere.md", body: "# App\n"},
		{name: "app-main/scripts/", typeflag: tar.TypeDir},
		{name: "app-main/scripts/build.sh", body: "#!/bin/sh\n", mode: 0o755},
	})
	dest := t.TempDir()
	if err := extractTarGz(bytes.NewReader(data), dest); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(dest, "runanywhere.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "# App\n" {
		t.Errorf("runanywhere.md = %q", got)
	}
	fi, err := os.Stat(filepath.Join(dest, "scripts", "build.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o100 == 0 {
		t.Error("build.sh lost its executable bit")
	}
}

func TestExtractRejectsPathTraversal(t *testing.T) {
	data := makeTarGz(t, []entry{
		{name: "app-main/../../evil", body: "boom"},
	})
	err := extractTarGz(bytes.NewReader(data), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("err = %v, want traversal rejection", err)
	}
}

func TestExtractRejectsEscapingSymlink(t *testing.T) {
	data := makeTarGz(t, []entry{
		{name: "app-main/link", typeflag: tar.TypeSymlink, linkname: "../../../etc/passwd"},
	})
	err := extractTarGz(bytes.NewReader(data), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("err = %v, want symlink rejection", err)
	}
}

func TestExtractAllowsInternalSymlink(t *testing.T) {
	data := makeTarGz(t, []entry{
		{name: "app-main/docs/", typeflag: tar.TypeDir},
		{name: "app-main/docs/readme.md", body: "hi"},
		{name: "app-main/README.md", typeflag: tar.TypeSymlink, linkname: "docs/readme.md"},
	})
	dest := t.TempDir()
	if err := extractTarGz(bytes.NewReader(data), dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hi" {
		t.Errorf("README.md via symlink = %q", got)
	}
}
