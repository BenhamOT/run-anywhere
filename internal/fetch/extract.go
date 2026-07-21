package fetch

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxExtractBytes caps total extracted size. Repos are source code; 2 GiB
// is generous, and the cap defends against decompression bombs.
const maxExtractBytes = 2 << 30

// extractTarGz unpacks a GitHub tarball into destDir, stripping the
// single top-level "repo-ref/" directory GitHub wraps everything in.
// Every path is checked against escape (zip-slip) before any write.
func extractTarGz(r io.Reader, destDir string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}

	tr := tar.NewReader(gz)
	var written int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		rel, ok := stripTopDir(hdr.Name)
		if !ok {
			continue // the top-level wrapper dir itself
		}
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("archive entry %q escapes the destination directory", hdr.Name)
		}
		dest := filepath.Join(destDir, rel)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if hdr.FileInfo().Mode()&0o100 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, maxExtractBytes-written+1))
			f.Close()
			if err != nil {
				return err
			}
			written += n
			if written > maxExtractBytes {
				return fmt.Errorf("archive exceeds %d byte extraction limit", int64(maxExtractBytes))
			}
		case tar.TypeSymlink:
			// Only allow links that stay inside the checkout.
			target := filepath.Join(filepath.Dir(rel), hdr.Linkname)
			if filepath.IsAbs(hdr.Linkname) || !filepath.IsLocal(target) {
				return fmt.Errorf("archive symlink %q -> %q escapes the destination directory", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, dest); err != nil {
				return err
			}
		default:
			// Ignore devices, FIFOs, hard links, and other exotica.
		}
	}
}

// stripTopDir removes the first path component. GitHub tarballs wrap the
// repo in "<repo>-<ref>/"; ok is false for the wrapper entry itself.
func stripTopDir(name string) (string, bool) {
	name = strings.TrimPrefix(name, "./")
	_, rest, found := strings.Cut(name, "/")
	if !found || rest == "" {
		return "", false
	}
	return rest, true
}
