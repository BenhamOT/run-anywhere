package linuxns

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The base image is the root filesystem every sandbox on the machine runs
// from, and it is unpacked with the user's own privileges — so an archive
// that could write outside the destination would be writing into the very
// machine this tool exists to protect. These tests are about that boundary,
// and about the rootfs-shaped entries a source-archive extractor would
// wrongly refuse.

func tarball(t *testing.T, entries []tar.Header, bodies map[string]string) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		hdr := h
		if body, ok := bodies[hdr.Name]; ok {
			hdr.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if body, ok := bodies[hdr.Name]; ok {
			if _, err := io.WriteString(tw, body); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return &buf
}

func TestExtractRootfsKeepsWhatARootFilesystemNeeds(t *testing.T) {
	dest := t.TempDir()
	src := tarball(t, []tar.Header{
		{Name: "./usr/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/bin/dash", Typeflag: tar.TypeReg, Mode: 0o755},
		// Absolute symlinks are everywhere in a root filesystem and are
		// only ever resolved inside the sandbox, after the pivot.
		{Name: "./bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"},
		{Name: "./etc/mtab", Typeflag: tar.TypeSymlink, Linkname: "/proc/self/mounts"},
		{Name: "./usr/bin/sh", Typeflag: tar.TypeLink, Linkname: "./usr/bin/dash"},
		// Device nodes cannot be created unprivileged; /dev is assembled
		// at boot instead, so skipping them must not fail the unpack.
		{Name: "./dev/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3, Mode: 0o666},
	}, map[string]string{"./usr/bin/dash": "#!/bin/sh\n"})

	if err := extractRootfs(src, dest); err != nil {
		t.Fatal(err)
	}

	if body, err := os.ReadFile(filepath.Join(dest, "usr/bin/dash")); err != nil || string(body) != "#!/bin/sh\n" {
		t.Errorf("regular file: %q, %v", body, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "usr/bin/dash")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("executable bit lost: %v, %v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(dest, "etc/mtab")); err != nil || target != "/proc/self/mounts" {
		t.Errorf("absolute symlink: %q, %v", target, err)
	}
	if target, err := os.Readlink(filepath.Join(dest, "bin")); err != nil || target != "usr/bin" {
		t.Errorf("relative symlink: %q, %v", target, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "usr/bin/sh")); err != nil {
		t.Errorf("hard link: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "dev/null")); err == nil {
		t.Error("a device node was created; it should have been skipped")
	}
}

func TestExtractRootfsRefusesToEscape(t *testing.T) {
	cases := []struct {
		name    string
		entries []tar.Header
	}{
		{
			"parent traversal",
			[]tar.Header{{Name: "../outside", Typeflag: tar.TypeReg, Mode: 0o644}},
		},
		{
			"absolute path",
			[]tar.Header{{Name: "/etc/passwd", Typeflag: tar.TypeReg, Mode: 0o644}},
		},
		{
			// The one that a naive extractor falls for: an earlier entry
			// makes a directory component a symlink pointing out of the
			// destination, and a later entry writes "into" it.
			"write through a symlinked parent",
			[]tar.Header{
				{Name: "./sneaky", Typeflag: tar.TypeSymlink, Linkname: "/tmp"},
				{Name: "./sneaky/owned", Typeflag: tar.TypeReg, Mode: 0o644},
			},
		},
		{
			"hard link out of the tree",
			[]tar.Header{{Name: "./link", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			err := extractRootfs(tarball(t, tc.entries, nil), dest)
			if err == nil {
				t.Fatalf("extraction of %q was allowed", tc.name)
			}
			if !strings.Contains(err.Error(), "escapes") && !strings.Contains(err.Error(), "not a directory") {
				t.Errorf("error %q does not explain the refusal", err)
			}
		})
	}
}

func TestBaseTarballNameMatchesTheArchitecture(t *testing.T) {
	index := `<a href="ubuntu-base-24.04-base-amd64.tar.gz">x</a>
<a href="ubuntu-base-24.04.2-base-amd64.tar.gz">x</a>
<a href="ubuntu-base-24.04.3-base-amd64.tar.gz">x</a>
<a href="ubuntu-base-24.04.3-base-arm64.tar.gz">x</a>`
	var best string
	for _, m := range tarballPattern.FindAllString(index, -1) {
		if !strings.HasSuffix(m, "-arm64.tar.gz") {
			continue
		}
		if m > best {
			best = m
		}
	}
	if best != "ubuntu-base-24.04.3-base-arm64.tar.gz" {
		t.Errorf("picked %q from the release index", best)
	}
}
