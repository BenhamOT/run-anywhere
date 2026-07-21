//go:build darwin

package vz

import "golang.org/x/sys/unix"

// clonefile is the APFS copy-on-write file clone: a 20 GiB base image
// becomes a per-instance disk in constant time and near-zero extra space.
func clonefile(src, dest string) error {
	return unix.Clonefile(src, dest, 0)
}
