//go:build !darwin

package vz

import "errors"

func clonefile(src, dest string) error {
	return errors.New("file cloning unsupported on this platform")
}
