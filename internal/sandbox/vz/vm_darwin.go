//go:build darwin

package vz

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"time"

	vzlib "github.com/Code-Hex/vz/v3"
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
}

type share struct {
	Tag      string
	HostPath string
}

// vmHandle wraps a started Virtualization.framework VM.
type vmHandle struct {
	vm       *vzlib.VirtualMachine
	mac      net.HardwareAddr
	hostname string
}

// buildAndStartVM assembles the VM (EFI boot, virtio-blk disk + seed ISO,
// NAT network with a random MAC, virtio-fs shares, serial console to a log
// file) and boots it.
func buildAndStartVM(ctx context.Context, cfg vmConfig) (*vmHandle, error) {
	variableStore, err := vzlib.NewEFIVariableStore(
		filepath.Join(cfg.InstanceDir, "efistore.nvram"),
		vzlib.WithCreatingEFIVariableStore(),
	)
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
	mac, err := vzlib.NewRandomLocallyAdministeredMACAddress()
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
	consoleAttachment, err := vzlib.NewFileSerialPortAttachment(filepath.Join(cfg.InstanceDir, "console.log"), false)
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

	h := &vmHandle{vm: vm, mac: mac.HardwareAddr(), hostname: cfg.Hostname}
	if err := h.waitState(ctx, vzlib.VirtualMachineStateRunning, 30*time.Second); err != nil {
		h.stop()
		return nil, err
	}
	return h, nil
}

// waitIP polls the macOS DHCP lease table until the guest's MAC shows up.
func (h *vmHandle) waitIP(ctx context.Context, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", leaseWaitError(h.mac)
		case <-tick.C:
			ip, err := lookupLeaseIP(dhcpdLeasesPath, h.mac, h.hostname)
			if err != nil {
				return "", err
			}
			if ip != "" {
				return ip, nil
			}
		}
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

// stop tears the VM down: polite ACPI request first, hard stop after.
func (h *vmHandle) stop() {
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
