//go:build darwin

package vz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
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
	// sshProbeTimeout bounds the "is the old connection still good?" check
	// on resume. A live connection answers in milliseconds; a dead one is
	// usually already in error. The budget is for the in-between case — a
	// socket the host has not given up on yet — where waiting longer only
	// delays the reconnect that is going to happen anyway.
	sshProbeTimeout = 5 * time.Second
	// reconnectTimeout bounds re-dialling after a resume. The guest is
	// already up, so this covers sshd being briefly unready and a DHCP
	// lease still settling, not a boot.
	reconnectTimeout = 90 * time.Second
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

	// A spec that names a StateDir owns that directory: the instance is
	// built into it once and re-attached to it on every boot after, and
	// Close leaves it behind. Without one the instance is ephemeral and
	// gets a throwaway dir in the cache that Close deletes.
	persist := spec.StateDir != ""
	instanceDir := spec.StateDir
	if !persist {
		instanceDir = filepath.Join(cacheDir, "vm", instanceName(spec.AppName))
	}
	if err := os.MkdirAll(instanceDir, 0o700); err != nil {
		return nil, err
	}
	diskPath := filepath.Join(instanceDir, diskFile)
	seedPath := filepath.Join(instanceDir, seedFile)

	// Re-attach when durable state is already there. Everything below
	// branches on this: a re-attached guest has its user, authorized_keys
	// and fstab baked into the disk from the boot that created it, and
	// cloud-init will not write them again (same instance-id).
	reattach := false
	if persist {
		if _, err := os.Stat(diskPath); err == nil {
			reattach = true
		}
	}
	// Never remove a directory we re-attached to: it holds the environment.
	cleanup := func() {
		if !reattach {
			os.RemoveAll(instanceDir)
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

	// RUNANYWHERE_DEBUG_KEEP=1: write the SSH key next to the VM state and
	// keep both after Close, so a failing guest can be inspected
	// (ssh -i debug_id runner@<ip>) while the VM is alive and post-mortemed
	// from the console log after.
	debugKeep := os.Getenv("RUNANYWHERE_DEBUG_KEEP") != ""

	var name string
	var signer ssh.Signer
	var mac net.HardwareAddr
	if reattach {
		meta, err := readMeta(instanceDir)
		if err != nil {
			return nil, err
		}
		// The guest's fstab was written for one share set and cloud-init
		// will not rewrite it. Booting anyway would give a VM whose /app
		// silently isn't the caller's directory.
		if !sameMounts(meta.Mounts, seedMounts) {
			return nil, fmt.Errorf("environment in %s was created with a different mount set (%v, now %v) — its guest fstab cannot be rewritten; destroy it and start again", instanceDir, meta.Mounts, seedMounts)
		}
		name = meta.Hostname
		if signer, err = loadSigner(filepath.Join(instanceDir, keyFile)); err != nil {
			return nil, fmt.Errorf("reading the key for environment %s: %w", instanceDir, err)
		}
		if meta.MAC != "" {
			if mac, err = net.ParseMAC(meta.MAC); err != nil {
				return nil, fmt.Errorf("environment %s records an unusable MAC %q: %w", instanceDir, meta.MAC, err)
			}
		}
		logf("Re-attaching to the existing guest disk in %s…", instanceDir)
	} else {
		name = instanceName(spec.AppName)
		if err := cloneDisk(basePath, diskPath); err != nil {
			cleanup()
			return nil, fmt.Errorf("cloning guest disk: %w", err)
		}
		sshSigner, authorizedKey, privKey, err := generateSSHKey()
		if err != nil {
			cleanup()
			return nil, err
		}
		signer = sshSigner
		if persist {
			// The disk outlives this process, so the key that reaches it
			// has to as well.
			if err := savePrivateKey(filepath.Join(instanceDir, keyFile), privKey); err != nil {
				cleanup()
				return nil, fmt.Errorf("saving the environment's key: %w", err)
			}
		} else if debugKeep {
			if pemBlock, err := ssh.MarshalPrivateKey(privKey, "runanywhere-debug"); err == nil {
				os.WriteFile(filepath.Join(instanceDir, debugKeyFile), pem.EncodeToMemory(pemBlock), 0o600)
			}
		}
		instanceID := newInstanceID()
		userData := renderUserData(name, authorizedKey, os.Getuid(), seedMounts)
		if err := writeSeedISO(seedPath, userData, renderMetaData(instanceID, name), renderNetworkConfig()); err != nil {
			cleanup()
			return nil, fmt.Errorf("writing cloud-init seed: %w", err)
		}
		if persist {
			// Generated here rather than inside the VM build, because a
			// durable environment has to record the address it will keep
			// asking DHCP for.
			if mac, err = randomMAC(); err != nil {
				cleanup()
				return nil, err
			}
			if err := writeMeta(instanceDir, &instanceMeta{
				Hostname:   name,
				InstanceID: instanceID,
				MAC:        mac.String(),
				Mounts:     seedMounts,
				Created:    time.Now(),
			}); err != nil {
				cleanup()
				return nil, fmt.Errorf("recording instance metadata: %w", err)
			}
		}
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
		MAC:         mac,
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	bootCtx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()

	// Boot failures keep instanceDir: the serial console log in it is
	// the only way to see why a guest didn't come up.
	consolePath := filepath.Join(instanceDir, consoleFile)
	bootFail := func(err error) (sandbox.Instance, error) {
		handle.stop()
		logf("Boot diagnostics kept in %s", instanceDir)
		logf("%s", consoleTail(consolePath, 15))
		return nil, fmt.Errorf("%w (guest console: %s)", err, consolePath)
	}

	client, err := handle.dialGuest(bootCtx, signer, logf)
	if err != nil {
		return bootFail(err)
	}

	inst := &instance{
		spec:        spec,
		handle:      handle,
		signer:      signer,
		logf:        logf,
		ssh:         client,
		instanceDir: instanceDir,
		persist:     persist,
		debugKeep:   debugKeep,
	}
	if err := inst.waitMounts(bootCtx, seedMounts); err != nil {
		inst.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	if persist {
		// Recorded per environment because this is where someone asks
		// "can I checkpoint this box?". Apple refuses save/restore for
		// configurations it cannot serialise — a virtio-fs share is one
		// of them, and every RunAnywhere VM has /app.
		ok, err := handle.saveRestoreSupported()
		switch {
		case err != nil:
			logf("Checkpoint (save/restore) support: no — %v", err)
		case ok:
			logf("Checkpoint (save/restore) support: yes")
		default:
			logf("Checkpoint (save/restore) support: no")
		}
	}
	logf("Sandbox ready.")
	return inst, nil
}

type instance struct {
	spec   sandbox.Spec
	handle *vmHandle
	// signer is kept because the SSH connection is not established once
	// and for all: a resume may have to dial the guest again.
	signer ssh.Signer
	logf   func(string, ...any)
	// sshMu guards ssh and paused. Everything the instance can do to the
	// guest — execs, liveness probes, every forwarded port — rides that one
	// connection, and Resume can replace it underneath all of them.
	sshMu       sync.Mutex
	ssh         *ssh.Client
	paused      bool
	instanceDir string
	forwarders  []*forwarder
	// firewalled records that the runtime egress policy has been
	// applied; it happens once, on the first exec without registry
	// access, and is never lifted for the instance's lifetime.
	// firewallMu guards the latch, because Exec can be called concurrently
	// (control-plane commands bypass the daemon's exec queue by design).
	firewallMu sync.Mutex
	firewalled bool
	// persist means instanceDir is the caller's StateDir: Close stops the
	// VM but leaves its disk, so a later Create re-attaches to it.
	persist bool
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
		code, err := runScript(ctx, i.client(), script, nil, nil)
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
	//
	// The lock is held only across the check-and-apply, not the command:
	// the session daemon serialises the execs an agent asks for, but its
	// control-plane commands (a managed process's liveness probe, a log
	// tail) deliberately run alongside them, and two of those arriving at
	// once must not race the latch or apply the ruleset twice.
	i.firewallMu.Lock()
	if cmd.Phase == sandbox.PhaseRun && !i.firewalled {
		if err := i.applyFirewall(ctx); err != nil {
			i.firewallMu.Unlock()
			return -1, err
		}
		i.firewalled = true
	}
	i.firewallMu.Unlock()
	return runGuest(ctx, i.client(), buildScript(i.spec, cmd, guestAppDir), cmd.Stdout, cmd.Stderr)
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
		code, err := runScript(ctx, i.client(), "sudo -n sh -c "+shellQuote(script), &out, &out)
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
		if code, err := runScript(ctx, i.client(), "true", nil, nil); err == nil && code == 0 {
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
	f, addr, err := startForward(i.forwardSSH, guestPort)
	if err != nil {
		return "", err
	}
	i.forwarders = append(i.forwarders, f)
	return addr, nil
}

// client is the instance's current connection to the guest. Read under the
// lock because Resume can replace it while an exec or a probe is running.
func (i *instance) client() *ssh.Client {
	i.sshMu.Lock()
	defer i.sshMu.Unlock()
	return i.ssh
}

// forwardSSH is what a forwarded port tunnels through, and the one place
// that refuses while the guest is paused.
//
// A frozen guest cannot acknowledge anything, so bytes written into the
// connection sit unacked until the host TCP stack gives up on it — which
// takes the connection down permanently, and with it every exec, every
// process probe and every other forward, none of which recover on their own.
// The port is the only part of a paused session reachable from outside, so
// it is the only way in for that damage. Refusing costs a caller one failed
// connection; tunnelling costs the whole box.
func (i *instance) forwardSSH() (*ssh.Client, error) {
	i.sshMu.Lock()
	defer i.sshMu.Unlock()
	if i.paused {
		return nil, errors.New("sandbox is paused")
	}
	if i.ssh == nil {
		return nil, errors.New("sandbox has no connection to the guest")
	}
	return i.ssh, nil
}

func (i *instance) setPaused(v bool) {
	i.sshMu.Lock()
	defer i.sshMu.Unlock()
	i.paused = v
}

// Pause suspends the guest's vCPUs. Nothing inside runs until Resume.
//
// The forwarding gate closes before the vCPUs stop, not after: a connection
// that slips through in between is one written into a frozen guest, which is
// exactly what the gate exists to prevent.
func (i *instance) Pause(ctx context.Context) error {
	i.setPaused(true)
	if err := i.handle.pause(ctx); err != nil {
		i.setPaused(false)
		return err
	}
	return nil
}

// Resume restarts a paused guest, and is a no-op on a running one.
//
// It re-establishes the SSH connection if the old one did not survive. A
// pause can outlive its connection — the host may have decided the socket
// was dead while the guest could not answer — and nothing else in an
// instance's life dials the guest again, so a resume that skipped this would
// hand back a box that boots, reports itself ready, and cannot be reached.
func (i *instance) Resume(ctx context.Context) error {
	if err := i.handle.resume(ctx); err != nil {
		return err
	}
	if err := i.reconnect(ctx); err != nil {
		return err
	}
	i.setPaused(false)
	return nil
}

// reconnect keeps the existing connection when it still works and dials a
// new one when it does not. The guest kept running from its own point of
// view, so nothing inside it is re-created here: the firewall latch, the
// toolchain and every managed process are guest state and stay as they were.
func (i *instance) reconnect(ctx context.Context) error {
	old := i.client()
	if old != nil {
		probeCtx, cancel := context.WithTimeout(ctx, sshProbeTimeout)
		alive := probeAlive(probeCtx, old)
		cancel()
		if alive {
			return nil
		}
		i.logf("Connection to the guest did not survive the pause; reconnecting…")
		old.Close()
	}
	dialCtx, cancel := context.WithTimeout(ctx, reconnectTimeout)
	defer cancel()
	client, err := i.handle.dialGuest(dialCtx, i.signer, i.logf)
	if err != nil {
		return fmt.Errorf("reconnecting to the guest after resume: %w", err)
	}
	i.sshMu.Lock()
	i.ssh = client
	i.sshMu.Unlock()
	return nil
}

// probeAlive reports whether c still answers, within ctx's budget.
//
// The probe runs in its own goroutine because opening an SSH channel is not
// context-aware: on a connection the host has not yet given up on, the
// request goes out and nothing replies until TCP exhausts its retransmits
// minutes later. The answer then is "re-dial" either way, so waiting for it
// would only make the resume slower. The goroutine finishes on its own when
// the call finally returns, and its channel is buffered so it never blocks.
func probeAlive(ctx context.Context, c *ssh.Client) bool {
	done := make(chan bool, 1)
	go func() {
		code, err := runScript(ctx, c, "true", nil, nil)
		done <- err == nil && code == 0
	}()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

// Close stops the VM. A persistent instance keeps its state dir — that
// directory is the environment, and a later Create re-attaches to it.
// Otherwise the ephemeral state (disk, seed, EFI vars) is deleted; data
// mounts live on the host and survive by design either way.
func (i *instance) Close(ctx context.Context) error {
	for _, f := range i.forwarders {
		f.Close()
	}
	// The disk is about to outlive this process: flush the guest's page
	// cache before the power goes away. Best-effort and bounded — a wedged
	// guest must not block teardown, and the ACPI stop below plus ext4's
	// journal are the real safety net.
	client := i.client()
	if i.persist && client != nil {
		syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		runScript(syncCtx, client, "sync", nil, nil)
		cancel()
	}
	if client != nil {
		client.Close()
	}
	i.handle.stop()
	if i.persist {
		return nil
	}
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
