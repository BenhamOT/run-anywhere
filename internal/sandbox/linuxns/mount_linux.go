//go:build linux

package linuxns

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Building the sandbox root. Everything here runs inside the new user and
// mount namespaces, as uid 0 mapped from the host user — which is what makes
// these mounts permitted at all, and what confines every one of them to this
// namespace. Nothing done here is visible on the host.
//
// The result is a root the sandbox cannot see past: an overlay of the shared
// base image and this instance's own writable layer, the approved repo dir
// bound at /app, a private /proc, /dev, /tmp and /run, and then pivot_root
// with the old root detached. After that call there is no path from inside
// to any host file that was not named in the spec.

// oldRootDir is where the host root is parked for the moment between
// pivot_root and detaching it.
const oldRootDir = ".runanywhere-oldroot"

// setupRoot assembles the sandbox root described by cfg and pivots into it.
func setupRoot(cfg configReq) error {
	// Detach this namespace's mount propagation from the host's, or every
	// mount below would travel back out to it.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mounts private: %w", err)
	}

	root := cfg.MergedDir
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	if err := mountRootLayer(cfg, root); err != nil {
		return err
	}

	// The approved workspace, then any extra data mounts. Both are host
	// directories a human agreed to, and the only host paths that survive
	// the pivot.
	if err := bindInto(root, cfg.AppDir, guestAppDir); err != nil {
		return fmt.Errorf("mounting the workspace at %s: %w", guestAppDir, err)
	}
	for _, m := range cfg.Mounts {
		if err := bindInto(root, m.HostPath, m.GuestPath); err != nil {
			return fmt.Errorf("mounting %s at %s: %w", m.HostPath, m.GuestPath, err)
		}
	}

	if err := mountKernelFS(root); err != nil {
		return err
	}
	if err := mountDev(root); err != nil {
		return err
	}
	return pivotInto(root)
}

// mountRootLayer puts the instance's root filesystem on root.
//
// With an upper layer it is an overlay: the base image stays read-only and
// shared between every sandbox on the machine, and everything this one
// writes lands in its own directory — which is exactly what makes a
// persistent environment's disk a directory the host can keep. Without one
// the tree is used directly, read-write; that mode exists for the one-time
// preparation of the base image itself, which has no lower layer to sit on.
func mountRootLayer(cfg configReq, root string) error {
	if cfg.UpperDir == "" {
		if err := unix.Mount(cfg.LowerDir, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("mounting the base tree: %w", err)
		}
		return nil
	}
	for _, d := range []string{cfg.UpperDir, cfg.WorkDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// userxattr is what makes overlayfs usable by an unprivileged user
	// namespace: it keeps its bookkeeping in user.* extended attributes
	// instead of trusted.*, which only real root may write.
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,userxattr",
		escapeMountOpt(cfg.LowerDir), escapeMountOpt(cfg.UpperDir), escapeMountOpt(cfg.WorkDir))
	if err := unix.Mount("overlay", root, "overlay", unix.MS_NOSUID, opts); err != nil {
		return fmt.Errorf("mounting the sandbox root overlay (%s): %w — this needs unprivileged overlayfs (Linux 5.11 or newer) on a filesystem that supports it", opts, err)
	}
	return nil
}

// escapeMountOpt protects the comma-separated option string from a path
// containing a comma or a backslash.
func escapeMountOpt(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	return strings.ReplaceAll(p, ",", `\,`)
}

// bindInto binds a host directory at guestPath under root, read-write but
// without setuid bits or device nodes: a directory a human approved for its
// contents should not also be a way to introduce either.
func bindInto(root, hostPath, guestPath string) error {
	if hostPath == "" {
		return nil
	}
	target := filepath.Join(root, guestPath)
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(hostPath, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	return unix.Mount("", target, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_REC|unix.MS_NOSUID|unix.MS_NODEV, "")
}

func mountKernelFS(root string) error {
	proc := filepath.Join(root, "proc")
	if err := os.MkdirAll(proc, 0o555); err != nil {
		return err
	}
	// A private /proc, showing this pid namespace only. Mounting it needs
	// the namespace to be our own, which is the reason the sandbox gets a
	// pid namespace even though nothing else here depends on one.
	if err := unix.Mount("proc", proc, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mounting /proc: %w", err)
	}
	// /sys is read-only and best-effort: plenty of tooling stats it, very
	// little needs it, and a kernel that refuses is not a reason to fail
	// the boot.
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(sys, 0o555); err == nil {
		unix.Mount("sysfs", sys, "sysfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC|unix.MS_RDONLY, "")
	}
	for _, m := range []struct {
		path string
		mode string
	}{
		{"tmp", "mode=1777"},
		{"run", "mode=0755"},
	} {
		p := filepath.Join(root, m.path)
		if err := os.MkdirAll(p, 0o755); err != nil {
			return err
		}
		if err := unix.Mount("tmpfs", p, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, m.mode); err != nil {
			return fmt.Errorf("mounting /%s: %w", m.path, err)
		}
	}
	return nil
}

// devNodes are the device files a sandbox needs. They are bind-mounted from
// the host's /dev because an unprivileged user namespace cannot create a
// device node itself — and this list is the whole of what gets in.
var devNodes = []string{"null", "zero", "full", "random", "urandom", "tty"}

func mountDev(root string) error {
	dev := filepath.Join(root, "dev")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		return err
	}
	// No MS_NODEV here: this is the one mount that carries device nodes.
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID, "mode=0755"); err != nil {
		return fmt.Errorf("mounting /dev: %w", err)
	}
	for _, name := range devNodes {
		target := filepath.Join(dev, name)
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return err
		}
		f.Close()
		if err := unix.Mount(filepath.Join("/dev", name), target, "", unix.MS_BIND, ""); err != nil {
			// /dev/tty is absent from some hosts (a daemon with no
			// controlling terminal still has the node, but be forgiving).
			os.Remove(target)
		}
	}
	pts := filepath.Join(dev, "pts")
	if err := os.MkdirAll(pts, 0o755); err != nil {
		return err
	}
	// newinstance keeps the pty numbering private to this sandbox.
	if err := unix.Mount("devpts", pts, "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err == nil {
		os.Symlink("pts/ptmx", filepath.Join(dev, "ptmx"))
	}
	shm := filepath.Join(dev, "shm")
	if err := os.MkdirAll(shm, 0o1777); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", shm, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
		return fmt.Errorf("mounting /dev/shm: %w", err)
	}
	for link, target := range map[string]string{
		"fd":     "/proc/self/fd",
		"stdin":  "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
	} {
		os.Symlink(target, filepath.Join(dev, link))
	}
	return nil
}

// pivotInto makes root the sandbox's whole world: after the old root is
// detached there is no directory entry left pointing at the host filesystem,
// so nothing inside can walk back out to it — not through "..", not through
// an absolute path, not through a symlink left in the base image.
func pivotInto(root string) error {
	old := filepath.Join(root, oldRootDir)
	if err := os.MkdirAll(old, 0o700); err != nil {
		return err
	}
	if err := unix.PivotRoot(root, old); err != nil {
		return fmt.Errorf("pivot_root into the sandbox: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	if err := unix.Unmount("/"+oldRootDir, unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detaching the host root: %w", err)
	}
	return os.Remove("/" + oldRootDir)
}

// bringUpLoopback puts the sandbox's own loopback interface up. It is the
// only interface the network namespace has, and the proxy listeners that are
// the sandbox's single route out live on it.
func bringUpLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// writeGuestFiles fills in the few files a bare rootfs expects the boot to
// have written. resolv.conf is deliberately empty: the sandbox has no
// resolver and no route to one, so a name lookup should fail at once rather
// than time out — every name that matters is resolved on the host, by the
// egress proxy, after the policy has allowed it.
func writeGuestFiles(hostname string) {
	os.MkdirAll("/etc", 0o755)
	os.WriteFile("/etc/hostname", []byte(hostname+"\n"), 0o644)
	os.WriteFile("/etc/hosts", []byte("127.0.0.1\tlocalhost "+hostname+"\n::1\tlocalhost ip6-localhost\n"), 0o644)
	os.WriteFile("/etc/resolv.conf", []byte("# RunAnywhere: this sandbox has no resolver.\n"+
		"# Names are resolved on the host by the egress proxy, and only for hosts the session's policy allows.\n"), 0o644)
	os.MkdirAll(guestHome, 0o700)
}
