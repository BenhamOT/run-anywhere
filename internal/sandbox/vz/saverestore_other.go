//go:build darwin && !arm64

package vz

import "errors"

// saveRestoreSupported is the Intel-Mac counterpart of the arm64 probe:
// Virtualization.framework only offers VM state save/restore on Apple
// silicon, so there is nothing to ask.
func (h *vmHandle) saveRestoreSupported() (bool, error) {
	return false, errors.New("VM state save/restore is only available on Apple silicon")
}
