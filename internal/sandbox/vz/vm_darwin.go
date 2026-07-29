//go:build darwin

package vz

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	vzlib "github.com/Code-Hex/vz/v3"
	"golang.org/x/crypto/ssh"
)

// vmConfig is everything needed to assemble one VM.
type vmConfig struct {
	InstanceDir string // holds disk, seed ISO, EFI vars, console log
	// Hostname is the instance's unique name, used as the DHCP lease
	// fallback identifier.
	Hostname    string
	DiskPath    string
	SeedISOPath string
	Shares      []share
	CPUs        uint
	MemoryBytes uint64
	// MAC pins the guest's hardware address. Empty means a fresh random
	// one, which is right for an ephemeral VM; a persistent environment
	// passes the address it was created with so its DHCP lease survives a
	// re-attach (see instanceMeta.MAC).
	MAC net.HardwareAddr
}

type share struct {
	Tag      string
	HostPath string
}

// vmHandle wraps a started Virtualization.framework VM.
type vmHandle struct {
	vm       *vzlib.VirtualMachine
	config   *vzlib.VirtualMachineConfiguration
	mac      net.HardwareAddr
	hostname string
}

// buildAndStartVM assembles the VM (EFI boot, virtio-blk disk + seed ISO,
// NAT network with a random MAC, virtio-fs shares, serial console to a log
// file) and boots it.
//
// Everything here is rebuilt from scratch on every boot except what lives
// in cfg.InstanceDir. For a persistent instance that directory already
// holds a disk and an EFI variable store from an earlier boot, and both are
// reused as they are.
func buildAndStartVM(ctx context.Context, cfg vmConfig) (*vmHandle, error) {
	// An existing variable store belongs to the disk we are re-attaching
	// to; opening it keeps the guest's boot entries. NewEFIVariableStore
	// with no options opens what is there, and the creating option refuses
	// to overwrite, so the branch is on the file's existence.
	nvramPath := filepath.Join(cfg.InstanceDir, nvramFile)
	var storeOpts []vzlib.NewEFIVariableStoreOption
	if _, err := os.Stat(nvramPath); errors.Is(err, os.ErrNotExist) {
		storeOpts = append(storeOpts, vzlib.WithCreatingEFIVariableStore())
	}
	variableStore, err := vzlib.NewEFIVariableStore(nvramPath, storeOpts...)
	if err != nil {
		return nil, fmt.Errorf("EFI variable store: %w", err)
	}
	bootLoader, err := vzlib.NewEFIBootLoader(vzlib.WithEFIVariableStore(variableStore))
	if err != nil {
		return nil, fmt.Errorf("EFI boot loader: %w", err)
	}

	config, err := vzlib.NewVirtualMachineConfiguration(bootLoader, cfg.CPUs, cfg.MemoryBytes)
	if err != nil {
		return nil, err
	}

	machineID, err := vzlib.NewGenericMachineIdentifier()
	if err != nil {
		return nil, err
	}
	platform, err := vzlib.NewGenericPlatformConfiguration(vzlib.WithGenericMachineIdentifier(machineID))
	if err != nil {
		return nil, err
	}
	config.SetPlatformVirtualMachineConfiguration(platform)

	// Storage: root disk (rw) + cloud-init seed (ro). Cached+fsync is
	// the combination Lima settled on for raw images on APFS; explicit
	// modes here because we observed intermittent guest-side EIO and
	// corrupted-page faults under write-heavy load with the defaults.
	diskAttachment, err := vzlib.NewDiskImageStorageDeviceAttachmentWithCacheAndSync(
		cfg.DiskPath, false, vzlib.DiskImageCachingModeCached, vzlib.DiskImageSynchronizationModeFsync)
	if err != nil {
		return nil, fmt.Errorf("root disk: %w", err)
	}
	disk, err := vzlib.NewVirtioBlockDeviceConfiguration(diskAttachment)
	if err != nil {
		return nil, err
	}
	seedAttachment, err := vzlib.NewDiskImageStorageDeviceAttachment(cfg.SeedISOPath, true)
	if err != nil {
		return nil, fmt.Errorf("cloud-init seed: %w", err)
	}
	seed, err := vzlib.NewVirtioBlockDeviceConfiguration(seedAttachment)
	if err != nil {
		return nil, err
	}
	config.SetStorageDevicesVirtualMachineConfiguration([]vzlib.StorageDeviceConfiguration{disk, seed})

	// NAT network with a random MAC we can look up in dhcpd_leases.
	natAttachment, err := vzlib.NewNATNetworkDeviceAttachment()
	if err != nil {
		return nil, err
	}
	netDevice, err := vzlib.NewVirtioNetworkDeviceConfiguration(natAttachment)
	if err != nil {
		return nil, err
	}
	mac, err := macAddress(cfg.MAC)
	if err != nil {
		return nil, err
	}
	netDevice.SetMACAddress(mac)
	config.SetNetworkDevicesVirtualMachineConfiguration([]*vzlib.VirtioNetworkDeviceConfiguration{netDevice})

	// virtio-fs shares: the repo at /app plus any data mounts.
	var fsDevices []vzlib.DirectorySharingDeviceConfiguration
	for _, s := range cfg.Shares {
		dir, err := vzlib.NewSharedDirectory(s.HostPath, false)
		if err != nil {
			return nil, fmt.Errorf("share %s: %w", s.Tag, err)
		}
		single, err := vzlib.NewSingleDirectoryShare(dir)
		if err != nil {
			return nil, err
		}
		fsDevice, err := vzlib.NewVirtioFileSystemDeviceConfiguration(s.Tag)
		if err != nil {
			return nil, err
		}
		fsDevice.SetDirectoryShare(single)
		fsDevices = append(fsDevices, fsDevice)
	}
	config.SetDirectorySharingDevicesVirtualMachineConfiguration(fsDevices)

	entropy, err := vzlib.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	config.SetEntropyDevicesVirtualMachineConfiguration([]*vzlib.VirtioEntropyDeviceConfiguration{entropy})

	// Serial console to a log file — the only window into boot failures.
	consoleAttachment, err := vzlib.NewFileSerialPortAttachment(filepath.Join(cfg.InstanceDir, consoleFile), false)
	if err != nil {
		return nil, err
	}
	console, err := vzlib.NewVirtioConsoleDeviceSerialPortConfiguration(consoleAttachment)
	if err != nil {
		return nil, err
	}
	config.SetSerialPortsVirtualMachineConfiguration([]*vzlib.VirtioConsoleDeviceSerialPortConfiguration{console})

	if ok, err := config.Validate(); !ok || err != nil {
		return nil, fmt.Errorf("VM configuration rejected: %w", err)
	}

	vm, err := vzlib.NewVirtualMachine(config)
	if err != nil {
		return nil, err
	}
	if err := vm.Start(); err != nil {
		return nil, fmt.Errorf("starting VM (is the binary signed with the com.apple.security.virtualization entitlement? run scripts/build.sh): %w", err)
	}

	h := &vmHandle{vm: vm, config: config, mac: mac.HardwareAddr(), hostname: cfg.Hostname}
	if err := h.waitState(ctx, vzlib.VirtualMachineStateRunning, 30*time.Second); err != nil {
		h.stop()
		return nil, err
	}
	return h, nil
}

// randomMAC returns a fresh locally administered hardware address, for a
// caller that has to record the address before the VM is built.
func randomMAC() (net.HardwareAddr, error) {
	m, err := vzlib.NewRandomLocallyAdministeredMACAddress()
	if err != nil {
		return nil, err
	}
	return m.HardwareAddr(), nil
}

// macAddress pins the guest to want, or generates a fresh locally
// administered address when the caller has none to reuse.
func macAddress(want net.HardwareAddr) (*vzlib.MACAddress, error) {
	if len(want) == 0 {
		return vzlib.NewRandomLocallyAdministeredMACAddress()
	}
	return vzlib.NewMACAddress(want)
}

// dialGuest waits for the guest to be reachable over SSH, re-reading the
// DHCP lease table between attempts rather than resolving the address
// once. That matters on a re-attach: macOS keeps old entries in
// dhcpd_leases, so the first lookup after a boot can still return the
// previous run's address, and a one-shot resolve would spend the whole
// boot timeout dialling something that is not there.
func (h *vmHandle) dialGuest(ctx context.Context, signer ssh.Signer, logf func(string, ...any)) (*ssh.Client, error) {
	var lastErr error = leaseWaitError(h.mac)
	announced := ""
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("guest never became reachable over SSH: %w (last error: %v)", ctx.Err(), lastErr)
		case <-time.After(time.Second):
		}
		ip, err := lookupLeaseIP(dhcpdLeasesPath, h.mac, h.hostname)
		if err != nil {
			return nil, err
		}
		if ip == "" {
			continue // no lease yet: the guest is still booting
		}
		if ip != announced {
			logf("VM is up at %s; waiting for SSH…", ip)
			announced = ip
		}
		client, err := dialSSHOnce(net.JoinHostPort(ip, "22"), signer)
		if err == nil {
			return client, nil
		}
		lastErr = err
	}
}

func (h *vmHandle) waitState(ctx context.Context, want vzlib.VirtualMachineState, timeout time.Duration) error {
	deadline := time.After(timeout)
	for {
		if h.vm.State() == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("VM did not reach state %v (state: %v)", want, h.vm.State())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// pause suspends the guest's vCPUs, leaving memory and devices intact.
func (h *vmHandle) pause(ctx context.Context) error {
	if h.vm.State() == vzlib.VirtualMachineStatePaused {
		return nil
	}
	if !h.vm.CanPause() {
		return fmt.Errorf("VM cannot be paused (state: %v)", h.vm.State())
	}
	if err := h.vm.Pause(); err != nil {
		return err
	}
	return h.waitState(ctx, vzlib.VirtualMachineStatePaused, 15*time.Second)
}

// resume restarts a paused guest. Resuming a running VM is a no-op, so a
// caller that lost track of the state can always call it.
func (h *vmHandle) resume(ctx context.Context) error {
	if h.vm.State() == vzlib.VirtualMachineStateRunning {
		return nil
	}
	if !h.vm.CanResume() {
		return fmt.Errorf("VM cannot be resumed (state: %v)", h.vm.State())
	}
	if err := h.vm.Resume(); err != nil {
		return err
	}
	return h.waitState(ctx, vzlib.VirtualMachineStateRunning, 15*time.Second)
}

// stop tears the VM down: polite ACPI request first, hard stop after.
func (h *vmHandle) stop() {
	// A paused guest can neither be asked to shut down nor flush its own
	// disk; get it running again first so the ACPI path below is real.
	if h.vm.State() == vzlib.VirtualMachineStatePaused {
		if err := h.resume(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "resuming the VM before stopping it: %v\n", err)
		}
	}
	if h.vm.CanRequestStop() {
		if ok, _ := h.vm.RequestStop(); ok {
			if err := h.waitState(context.Background(), vzlib.VirtualMachineStateStopped, 15*time.Second); err == nil {
				return
			}
		}
	}
	if h.vm.CanStop() {
		h.vm.Stop()
		h.waitState(context.Background(), vzlib.VirtualMachineStateStopped, 10*time.Second)
	}
	runtime.KeepAlive(h.vm)
}
