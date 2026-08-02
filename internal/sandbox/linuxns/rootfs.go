package linuxns

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// The base image: a stock Ubuntu base rootfs, the same distribution the vz
// backend's guest runs, so a session behaves the same on either platform and
// internal/toolchain needs no per-backend special cases.
//
// It arrives as a tarball rather than a disk image because this backend has
// no disk: the sandbox root is a directory tree, shared read-only between
// every instance on the machine, with each instance's writes landing in an
// overlay of its own.
const (
	ubuntuRelease  = "24.04"
	ubuntuCodename = "noble"
	// pinnedPointRelease is the exact build to fetch. The mirror publishes
	// point releases and eventually retires older ones, so this is a
	// starting guess: baseTarballName asks the release directory what it
	// actually has and only falls back to this.
	pinnedPointRelease = "24.04.3"
	// maxRootfsBytes caps extraction. The tree is ~80 MB unpacked; the cap
	// is what stops a corrupted or hostile archive filling the disk.
	maxRootfsBytes = 4 << 30
)

func releaseDirURL() string {
	return "https://cdimage.ubuntu.com/ubuntu-base/releases/" + ubuntuRelease + "/release/"
}

// baseArch is the Ubuntu architecture name for this machine.
func baseArch() string {
	if runtime.GOARCH == "amd64" {
		return "amd64"
	}
	return "arm64"
}

var tarballPattern = regexp.MustCompile(`ubuntu-base-` + regexp.QuoteMeta(ubuntuRelease) + `(?:\.\d+)?-base-(?:amd64|arm64)\.tar\.gz`)

// baseTarballName picks the file to download by reading the release
// directory, so a retired point release does not break every new install. A
// mirror that will not answer falls back to the pinned name, which is still
// the common case working offline-ish (the download itself will report a
// clearer error if that name is gone too).
func baseTarballName(ctx context.Context, arch string) string {
	fallback := fmt.Sprintf("ubuntu-base-%s-base-%s.tar.gz", pinnedPointRelease, arch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseDirURL(), nil)
	if err != nil {
		return fallback
	}
	req.Header.Set("User-Agent", "runanywhere")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallback
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fallback
	}
	best := ""
	for _, m := range tarballPattern.FindAllString(string(body), -1) {
		if !strings.HasSuffix(m, "-"+arch+".tar.gz") {
			continue
		}
		if m > best {
			best = m // lexical order tracks point releases here
		}
	}
	if best == "" {
		return fallback
	}
	return best
}

// downloadBaseTarball fetches name into dest and checks it against the
// mirror's SHA256SUMS.
//
// The checksum is not theatre even over TLS: this tarball becomes the root
// filesystem every sandbox on the machine runs from, so it is the one
// download where a truncated or swapped file has to fail loudly rather than
// produce a subtly broken guest.
func downloadBaseTarball(ctx context.Context, name, dest string, logf func(string, ...any)) error {
	want, err := fetchChecksum(ctx, name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseDirURL()+name, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "runanywhere")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", releaseDirURL()+name, resp.Status)
	}
	logf("Downloading the sandbox base image (%d MB, one-time)…", resp.ContentLength/1e6)

	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, sum), &progressReader{r: resp.Body, total: resp.ContentLength, logf: logf})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		os.Remove(tmp)
		return fmt.Errorf("base image checksum mismatch for %s: got %s, want %s", name, got, want)
	}
	return os.Rename(tmp, dest)
}

// fetchChecksum reads the expected SHA256 of name out of the release
// directory's SHA256SUMS.
func fetchChecksum(ctx context.Context, name string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseDirURL()+"SHA256SUMS", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "runanywhere")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetching the base image checksums: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %sSHA256SUMS: %s", releaseDirURL(), resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum published for %s", name)
}

// progressReader logs download progress every ~10%.
type progressReader struct {
	r     io.Reader
	total int64
	read  int64
	last  int64
	logf  func(string, ...any)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.read += int64(n)
	if p.total > 0 && (p.read-p.last)*10 >= p.total {
		p.last = p.read
		p.logf("  … %d%%", p.read*100/p.total)
	}
	return n, err
}

// extractRootfs unpacks a rootfs tarball into destDir.
//
// This is not the same job as unpacking a source archive, and the
// differences matter. Absolute symlinks are kept, because a root filesystem
// is full of them and they only ever resolve inside the sandbox, after the
// pivot. Ownership is dropped, because an unprivileged extraction cannot
// reproduce it — and does not need to: the single uid mapping makes
// everything here belong to root inside. Device nodes are skipped for the
// same reason, and the sandbox gets the handful it needs bind-mounted
// instead.
//
// What is *not* relaxed is where a write may land. Every path must stay
// inside destDir, every parent component must be a real directory rather
// than a symlink that could redirect the write, and an existing entry is
// removed rather than opened — which together is what stops an archive from
// using its own earlier entries to escape.
func extractRootfs(r io.Reader, destDir string) error {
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
		rel := strings.TrimPrefix(hdr.Name, "./")
		if rel == "" || rel == "." {
			continue
		}
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("archive entry %q escapes the destination directory", hdr.Name)
		}
		dest := filepath.Join(destDir, rel)
		if err := ensureRealDir(destDir, filepath.Dir(rel)); err != nil {
			return err
		}
		mode := hdr.FileInfo().Mode().Perm()

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, mode|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			os.Remove(dest)
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode|0o600)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, maxRootfsBytes-written+1))
			f.Close()
			if err != nil {
				return err
			}
			written += n
			if written > maxRootfsBytes {
				return fmt.Errorf("base image exceeds the %d byte extraction limit", int64(maxRootfsBytes))
			}
		case tar.TypeSymlink:
			os.Remove(dest)
			if err := os.Symlink(hdr.Linkname, dest); err != nil {
				return err
			}
		case tar.TypeLink:
			target := strings.TrimPrefix(hdr.Linkname, "./")
			if !filepath.IsLocal(target) {
				return fmt.Errorf("archive hard link %q -> %q escapes the destination directory", hdr.Name, hdr.Linkname)
			}
			os.Remove(dest)
			if err := os.Link(filepath.Join(destDir, target), dest); err != nil {
				// A link to something we skipped (a device node) is not
				// worth failing the whole extraction over.
				continue
			}
		default:
			// Device nodes, fifos and sockets: skipped deliberately. An
			// unprivileged extraction cannot create them, and /dev is
			// assembled at boot instead.
		}
	}
}

// ensureRealDir creates rel under root, refusing to walk through anything
// that is not a real directory.
func ensureRealDir(root, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		switch {
		case os.IsNotExist(err):
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
		case err != nil:
			return err
		case !fi.IsDir():
			return fmt.Errorf("archive entry would be written through %q, which is not a directory", cur)
		}
	}
	return nil
}
