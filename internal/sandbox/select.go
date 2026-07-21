package sandbox

import (
	"fmt"
	"runtime"
)

// backendForOS is swapped in tests; by default it maps GOOS to the real
// platform backend constructors registered in New.
var backendForOS = map[string]func() Backend{}

// Register makes a backend constructor selectable for a GOOS. Platform
// packages call this from init via the parent wiring in cmd.
func Register(goos string, ctor func() Backend) {
	backendForOS[goos] = ctor
}

// ForHost picks the isolation backend for the current platform.
func ForHost() (Backend, error) {
	ctor, ok := backendForOS[runtime.GOOS]
	if !ok {
		return nil, fmt.Errorf("no sandbox backend for %s yet (v1 targets macOS and Linux first)", runtime.GOOS)
	}
	return ctor(), nil
}
