package vz

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	qcow2reader "github.com/lima-vm/go-qcow2reader"
	"github.com/lima-vm/go-qcow2reader/convert"
)

// The guest base image: a stock Ubuntu cloud image (cloud-init included).
// Downloaded once, converted from qcow2 to the raw format
// Virtualization.framework requires (pure-Go conversion via the Lima
// project's qcow2 reader — no qemu-img on the user's machine).
const (
	imageName = "ubuntu-24.04"
	// diskSizeBytes is the virtual disk size after conversion; the raw
	// file is sparse and cloud-init grows the root filesystem into it
	// on first boot.
	diskSizeBytes = 20 << 30
)

func baseImageURL() string {
	arch := "arm64"
	if runtime.GOARCH == "amd64" {
		arch = "amd64"
	}
	return fmt.Sprintf("https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-%s.img", arch)
}

// ensureBaseImage returns the path of the ready-to-boot raw base image,
// downloading and converting it on first use. logf reports progress —
// silent multi-minute steps feel broken.
func ensureBaseImage(ctx context.Context, cacheDir string, logf func(format string, args ...any)) (string, error) {
	rawPath := filepath.Join(cacheDir, "images", fmt.Sprintf("%s-%s.raw", imageName, runtime.GOARCH))
	if _, err := os.Stat(rawPath); err == nil {
		return rawPath, nil
	}
	if err := os.MkdirAll(filepath.Dir(rawPath), 0o755); err != nil {
		return "", err
	}

	qcowPath := rawPath + ".qcow2.download"
	if err := downloadFile(ctx, baseImageURL(), qcowPath, logf); err != nil {
		return "", fmt.Errorf("downloading guest base image: %w", err)
	}
	defer os.Remove(qcowPath)

	logf("Preparing guest base image (one-time)…")
	if err := convertToRaw(qcowPath, rawPath); err != nil {
		os.Remove(rawPath)
		return "", fmt.Errorf("converting guest base image: %w", err)
	}
	if err := os.Truncate(rawPath, diskSizeBytes); err != nil {
		os.Remove(rawPath)
		return "", err
	}
	logf("Guest base image ready.")
	return rawPath, nil
}

func downloadFile(ctx context.Context, url, dest string, logf func(string, ...any)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}

	logf("Downloading guest base image (%d MB, one-time)…", resp.ContentLength/1e6)
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, &progressReader{r: resp.Body, total: resp.ContentLength, logf: logf})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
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

func convertToRaw(qcowPath, rawPath string) error {
	src, err := os.Open(qcowPath)
	if err != nil {
		return err
	}
	defer src.Close()
	img, err := qcow2reader.Open(src)
	if err != nil {
		return err
	}
	defer img.Close()

	dst, err := os.Create(rawPath)
	if err != nil {
		return err
	}
	if err := convert.Convert(dst, img, convert.Options{}); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

// cloneDisk makes a per-instance copy of the base image. On APFS this is
// an instant copy-on-write clone; elsewhere it falls back to a sparse-
// preserving copy.
func cloneDisk(base, dest string) error {
	if err := clonefile(base, dest); err == nil {
		return nil
	}
	src, err := os.Open(base)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.Create(dest)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(dest)
		return err
	}
	return dst.Close()
}
