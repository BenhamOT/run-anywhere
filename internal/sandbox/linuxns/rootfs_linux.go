//go:build linux

package linuxns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"runanywhere/internal/egress/registry"
	"runanywhere/internal/sandbox"
)

// prepVersion identifies what a prepared base image contains. It is derived
// from the script rather than maintained by hand, because a hand-maintained
// version is a step that gets skipped: an edit to the script that forgets to
// bump it leaves every existing machine running a base image that silently
// lacks whatever the edit added, and the only symptom is a session failing
// somewhere else entirely.
//
// It follows that prepScript must stay idempotent — a changed script is
// re-run over the tree that the previous one built.
func prepVersion() string {
	sum := sha256.Sum256([]byte(prepScript))
	return hex.EncodeToString(sum[:8])
}

// prepScript turns the stock Ubuntu base tree into RunAnywhere's base image.
//
// It installs the small set of things a session may need before it has been
// granted any network at all: python3 and pip (so a zero-grant execute_code
// works offline, which is the whole point of the fast path, and so a pip
// session needs only its registries rather than the apt mirrors as well),
// ca-certificates and curl (so an approved host is reachable and
// verifiable), and procps (so an agent can see what is running in its box).
//
// The apt configuration it writes is the load-bearing part, and it applies
// to every later install in every sandbox, not just to this one — see the
// comments in the file itself.
//
// It also leaves a sudo shim behind. Everything in the sandbox already runs
// as uid 0 of a user namespace, so there is nothing to escalate to and no
// sudo to install — but internal/toolchain writes `sudo apt-get …` because
// the macOS guest needs it, and a backend that made the toolchain
// backend-aware would be trading a one-file shim for a fork in every
// runtime's setup commands.
const prepScript = `set -e
mkdir -p /etc/apt/apt.conf.d /usr/local/bin
cat > /etc/apt/apt.conf.d/99runanywhere <<'APTCONF'
// The sandbox is a single-uid user namespace: there is no unprivileged
// _apt user to drop to, and apt's own sandboxing is redundant inside one.
APT::Sandbox::User "root";
Acquire::Retries "3";
// Recommends are off for the whole sandbox, not just this install. Only
// one uid and gid are mapped in here, so a maintainer script that chowns
// to another account fails outright — and the packages that do it
// (openssh-client, dbus, the font stack) arrive as recommends of things a
// session actually asked for, taking the install down with them. Every
// runtime internal/toolchain provisions installs cleanly without them.
APT::Install-Recommends "false";
APTCONF
apt-get update -q
apt-get install -y -q python3 python3-pip ca-certificates curl procps
apt-get clean
rm -rf /var/lib/apt/lists/*
cat > /usr/local/bin/sudo <<'SUDOSHIM'
#!/bin/sh
# RunAnywhere sandbox: commands here already run as uid 0 inside a user
# namespace that maps only your own host account, so this shim drops sudo's
# options and runs the command. It grants nothing; there is nothing to grant.
while [ $# -gt 0 ]; do
  case "$1" in
    -u|-g|-p|-C) shift 2 ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || exit 0
exec "$@"
SUDOSHIM
chmod 0755 /usr/local/bin/sudo
`

// ensureBaseRootfs returns the path of the prepared base tree, building it
// on first use. Every sandbox on the machine shares it read-only, so this
// runs once and then costs nothing.
func ensureBaseRootfs(ctx context.Context, cacheDir string, logf func(string, ...any)) (string, error) {
	arch := baseArch()
	root := filepath.Join(cacheDir, "rootfs")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	tree := filepath.Join(root, fmt.Sprintf("ubuntu-%s-%s", ubuntuRelease, arch))
	marker := tree + ".ready"
	if ready(marker) {
		return tree, nil
	}

	// Sessions start concurrently, and two of them unpacking the same tree
	// over each other would leave neither usable. The lock is released by
	// the kernel however this process ends.
	unlock, err := lockBase(root + "/.build.lock")
	if err != nil {
		return "", err
	}
	defer unlock()
	if ready(marker) {
		return tree, nil // built while we waited
	}

	if err := unpackBase(ctx, root, tree, arch, logf); err != nil {
		return "", err
	}
	logf("Preparing the sandbox base image (one-time; this installs python3, pip, curl and ca-certificates into it)…")
	if err := prepareBase(ctx, tree, logf); err != nil {
		return "", fmt.Errorf("preparing the sandbox base image: %w", err)
	}
	if err := os.WriteFile(marker, []byte(prepVersion()+"\n"), 0o644); err != nil {
		return "", err
	}
	logf("Sandbox base image ready.")
	return tree, nil
}

func ready(marker string) bool {
	data, err := os.ReadFile(marker)
	return err == nil && strings.TrimSpace(string(data)) == prepVersion()
}

func lockBase(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}

// unpackBase downloads and extracts the stock tree, unless a previous run
// already got that far. The tarball is removed once it is unpacked: it is
// reproducible from the mirror and there is no reason to keep 30 MB of it
// around.
func unpackBase(ctx context.Context, root, tree, arch string, logf func(string, ...any)) error {
	if _, err := os.Stat(filepath.Join(tree, "usr", "bin", "dpkg")); err == nil {
		return nil
	}
	name := baseTarballName(ctx, arch)
	tarball := filepath.Join(root, name)
	if _, err := os.Stat(tarball); err != nil {
		if err := downloadBaseTarball(ctx, name, tarball, logf); err != nil {
			return fmt.Errorf("downloading the sandbox base image: %w", err)
		}
	}
	logf("Unpacking the sandbox base image (one-time)…")
	tmp := tree + ".tmp"
	os.RemoveAll(tmp)
	f, err := os.Open(tarball)
	if err != nil {
		return err
	}
	err = extractRootfs(f, tmp)
	f.Close()
	if err != nil {
		os.RemoveAll(tmp)
		return fmt.Errorf("unpacking the sandbox base image: %w", err)
	}
	os.RemoveAll(tree)
	if err := os.Rename(tmp, tree); err != nil {
		return err
	}
	os.Remove(tarball)
	return nil
}

// prepareBase runs prepScript inside a sandbox whose root *is* the base
// tree, writable and with no layer over it.
//
// Doing it in the sandbox rather than on the host is the point: apt and
// dpkg write all over a root filesystem, and this is the only way to let
// them do that without any of it touching the machine. The egress it gets
// is the toolchain's own provisioning allowlist — the same hosts a session's
// runtime setup reaches, and nothing else.
func prepareBase(ctx context.Context, tree string, logf func(string, ...any)) error {
	work, err := os.MkdirTemp("", "runanywhere-rootfs-prep-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	appDir := filepath.Join(work, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		return err
	}

	inst, err := newInstance(ctx, instanceOptions{
		spec: sandbox.Spec{
			AppName: "rootfs-prep",
			RepoDir: appDir,
			Network: sandbox.NetworkPolicy{ProvisionHosts: registry.Provision().Hosts()},
		},
		lower:  tree,
		merged: filepath.Join(work, "merged"),
		dir:    work,
		// The temp dir is removed above; nothing here should also try.
		persist: true,
		logf:    logf,
	})
	if err != nil {
		return err
	}
	defer inst.Close(context.WithoutCancel(ctx))

	var out strings.Builder
	code, err := inst.Exec(ctx, sandbox.Command{
		Shell:  prepScript,
		Phase:  sandbox.PhaseProvision,
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the preparation commands exited with status %d:\n%s", code, strings.TrimSpace(out.String()))
	}
	return nil
}
