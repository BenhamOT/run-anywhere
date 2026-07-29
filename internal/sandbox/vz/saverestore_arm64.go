//go:build darwin && arm64

package vz

// saveRestoreSupported reports whether Virtualization.framework would let
// this VM's state be checkpointed to a file (Pause + SaveMachineStateToPath)
// and restored later.
//
// It is a probe, not a feature: nothing in RunAnywhere depends on the
// answer. Durable environments are built on the guest disk surviving a
// stop, which needs no framework support at all. This exists so the
// question "why don't we snapshot instead?" is settled by what the host
// actually reports — Apple refuses configurations it cannot serialise, and
// every RunAnywhere VM carries a virtio-fs share for /app.
func (h *vmHandle) saveRestoreSupported() (bool, error) {
	return h.config.ValidateSaveRestoreSupport()
}
