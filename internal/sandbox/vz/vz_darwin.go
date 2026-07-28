//go:build darwin

package vz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"runanywhere/internal/sandbox"
)

// guestAppDir is where the repo share is mounted inside the guest. Kept in
// sync with session.GuestAppDir via the shared constant contract.
const guestAppDir = "/app"

const (
	defaultCPUs      = 4
	defaultMemoryGiB = 4
	// bootTimeout covers EFI boot + cloud-init user setup + sshd on
	// first boot of a fresh image.
	bootTimeout = 5 * time.Minute
)

func newPlatformBackend() sandbox.Backend { return &backend{} }

type backend struct{}

func (b *backend) Name() string { return "macos-vz" }

func (b *backend) Available(ctx context.Context) error { return nil }

func (b *backend) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Instance, error) {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	cacheDir = filepath.Join(cacheDir, "runanywhere")
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	basePath, err := ensureBaseImage(ctx, cacheDir, logf)
	if err != nil {
		return nil, err
	}

	name := instanceName(spec.AppName)
	instanceDir := filepath.Join(cacheDir, "vm", name)
	if err := os.MkdirAll(instanceDir, 0o755); err != nil {
		return nil, err
	}
	cleanup := func() { os.RemoveAll(instanceDir) }

	diskPath := filepath.Join(instanceDir, "disk.img")
	if err := cloneDisk(basePath, diskPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("cloning guest disk: %w", err)
	}

	signer, authorizedKey, privKey, err := generateSSHKey()
	if err != nil {
		cleanup()
		return nil, err
	}
	// RUNANYWHERE_DEBUG_KEEP=1: write the ephemeral SSH key next to the
	// VM state and keep both after Close, so a failing guest can be
	// inspected (ssh -i debug_id runner@<ip>) while the VM is alive and
	// post-mortemed from the console log after.
	debugKeep := os.Getenv("RUNANYWHERE_DEBUG_KEEP") != ""
	if debugKeep {
		if pemBlock, err := ssh.MarshalPrivateKey(privKey, "runanywhere-debug"); err == nil {
			os.WriteFile(filepath.Join(instanceDir, "debug_id"), pem.EncodeToMemory(pemBlock), 0o600)
		}
	}

	// Shares: the repo at /app, then each data mount.
	shares := []share{{Tag: "app", HostPath: spec.RepoDir}}
	seedMounts := []seedMount{{Tag: "app", GuestPath: guestAppDir}}
	for i, m := range spec.DataMounts {
		tag := fmt.Sprintf("data%d", i)
		shares = append(shares, share{Tag: tag, HostPath: m.HostPath})
		seedMounts = append(seedMounts, seedMount{Tag: tag, GuestPath: m.GuestPath})
	}

	seedPath := filepath.Join(instanceDir, "seed.iso")
	userData := renderUserData(name, authorizedKey, os.Getuid(), seedMounts)
	if err := writeSeedISO(seedPath, userData, renderMetaData(newInstanceID(), name), renderNetworkConfig()); err != nil {
		cleanup()
		return nil, fmt.Errorf("writing cloud-init seed: %w", err)
	}

	logf("Starting sandbox VM…")
	cpus := uint(defaultCPUs)
	if n := uint(runtime.NumCPU()); n < cpus {
		cpus = n
	}
	handle, err := buildAndStartVM(ctx, vmConfig{
		InstanceDir: instanceDir,
		Hostname:    name,
		DiskPath:    diskPath,
		SeedISOPath: seedPath,
		Shares:      shares,
		CPUs:        cpus,
		MemoryBytes: defaultMemoryGiB << 30,
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	bootCtx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()

	// Boot failures keep instanceDir: the serial console log in it is
	// the only way to see why a guest didn't come up.
	consolePath := filepath.Join(instanceDir, "console.log")
	bootFail := func(err error) (sandbox.Instance, error) {
		handle.stop()
		logf("Boot diagnostics kept in %s", instanceDir)
		logf("%s", consoleTail(consolePath, 15))
		return nil, fmt.Errorf("%w (guest console: %s)", err, consolePath)
	}

	ip, err := handle.waitIP(bootCtx, bootTimeout)
	if err != nil {
		return bootFail(err)
	}
	logf("VM is up at %s; waiting for SSH…", ip)

	client, err := dialSSH(bootCtx, net.JoinHostPort(ip, "22"), signer)
	if err != nil {
		return bootFail(err)
	}

	inst := &instance{
		spec:        spec,
		handle:      handle,
		ssh:         client,
		instanceDir: instanceDir,
		debugKeep:   debugKeep,
	}
	if err := inst.waitMounts(bootCtx, seedMounts); err != nil {
		inst.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	logf("Sandbox ready.")
	return inst, nil
}

type instance struct {
	spec        sandbox.Spec
	handle      *vmHandle
	ssh         *ssh.Client
	instanceDir string
	forwarders  []*forwarder
	// firewalled records that the runtime egress policy has been
	// applied; it happens once, on the first exec without registry
	// access, and is never lifted for the instance's lifetime.
	firewalled bool
	// debugKeep preserves the instance dir (console log, debug key)
	// through Close for post-mortem inspection.
	debugKeep bool
}

// waitMounts blocks until every virtio-fs share is actually mounted in the
// guest — SSH often comes up moments before cloud-init finishes `mount -a`
// (mounts are declared nofail so boot never hangs on them).
func (i *instance) waitMounts(ctx context.Context, mounts []seedMount) error {
	var checks []string
	for _, m := range mounts {
		checks = append(checks, fmt.Sprintf("mountpoint -q %s", shellQuote(m.GuestPath)))
	}
	script := strings.Join(checks, " && ")
	deadline := time.After(90 * time.Second)
	for {
		code, err := runScript(ctx, i.ssh, script, nil, nil)
		if err == nil && code == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("virtio-fs shares never mounted in the guest (console: %s)", filepath.Join(i.instanceDir, "console.log"))
		case <-time.After(2 * time.Second):
		}
	}
}

func (i *instance) Exec(ctx context.Context, cmd sandbox.Command) (int, error) {
	// The first user command locks egress down to the approved run-phase
	// allowlist, for the rest of the instance's life. Keying this on the
	// phase rather than on a registry flag is what makes it fire in every
	// session: a registries-approved session used to skip the lockdown
	// entirely and run with no firewall at all.
	if cmd.Phase == sandbox.PhaseRun && !i.firewalled {
		if err := i.applyFirewall(ctx); err != nil {
			return -1, err
		}
		i.firewalled = true
	}
	script := buildScript(i.spec, cmd, guestAppDir)
	return runScript(ctx, i.ssh, script, cmd.Stdout, cmd.Stderr)
}

func (i *instance) applyFirewall(ctx context.Context) error {
	policy, err := i.spec.Network.EgressFor(sandbox.PhaseRun)
	if err != nil {
		return fmt.Errorf("applying network policy: %w", err)
	}
	script, err := renderFirewallScript(policy)
	if err != nil {
		return err
	}
	// nft -f replaces the ruleset atomically, so the apply is idempotent
	// and safe to retry — which matters because VZ guests occasionally
	// kill a process with a spurious SIGILL (observed in the wild here;
	// same script succeeds on retry).
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		var out strings.Builder
		code, err := runScript(ctx, i.ssh, "sudo -n sh -c "+shellQuote(script), &out, &out)
		if err == nil && code == 0 {
			lastErr = nil
			break
		}
		if err != nil {
			lastErr = fmt.Errorf("applying network policy: %w", err)
		} else {
			lastErr = fmt.Errorf("applying network policy failed (status %d): %s", code, strings.TrimSpace(out.String()))
		}
		select {
		case <-ctx.Done():
			return lastErr
		case <-time.After(2 * time.Second):
		}
	}
	if lastErr != nil {
		return lastErr
	}
	// The first packets after the policy change can be dropped while
	// conntrack catches up; probe until the exec path is stable again.
	deadline := time.After(15 * time.Second)
	for {
		if code, err := runScript(ctx, i.ssh, "true", nil, nil); err == nil && code == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("SSH control channel did not stabilize after applying the network policy")
		case <-time.After(time.Second):
		}
	}
}

func (i *instance) ForwardPort(ctx context.Context, guestPort int) (string, error) {
	f, addr, err := startForward(i.ssh, guestPort)
	if err != nil {
		return "", err
	}
	i.forwarders = append(i.forwarders, f)
	return addr, nil
}

// Close stops the VM and deletes its ephemeral state (disk, seed, EFI
// vars). Data mounts live on the host and survive by design.
func (i *instance) Close(ctx context.Context) error {
	for _, f := range i.forwarders {
		f.Close()
	}
	if i.ssh != nil {
		i.ssh.Close()
	}
	i.handle.stop()
	if i.debugKeep {
		fmt.Fprintf(os.Stderr, "RUNANYWHERE_DEBUG_KEEP: VM state kept in %s\n", i.instanceDir)
		return nil
	}
	return os.RemoveAll(i.instanceDir)
}

// consoleTail returns the last n lines of the guest serial console log
// for boot-failure diagnostics.
func consoleTail(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "(no console output captured)"
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return "--- guest console (tail) ---\n" + strings.Join(lines, "\n")
}

var unsafeNameChars = regexp.MustCompile(`[^a-zA-Z0-9-]+`)

func instanceName(appName string) string {
	slug := strings.Trim(unsafeNameChars.ReplaceAllString(appName, "-"), "-")
	if slug == "" {
		slug = "app"
	}
	if len(slug) > 40 {
		slug = slug[:40]
	}
	var b [4]byte
	rand.Read(b[:])
	return strings.ToLower(slug) + "-" + hex.EncodeToString(b[:])
}
