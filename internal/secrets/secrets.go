// Package secrets stores app secrets in the OS keychain, scoped per-app.
// Values are only ever injected into the sandbox as env vars at launch —
// never written into the repo dir, never shared across apps.
package secrets

import "errors"

// ErrNotFound means no value is stored for that app/name pair.
var ErrNotFound = errors.New("secret not found")

// Store persists secret values per app.
type Store interface {
	// Get returns the stored value or ErrNotFound.
	Get(app, name string) (string, error)
	// Set stores or replaces a value.
	Set(app, name, value string) error
}

// NewStore returns the platform keychain store, or a null store that
// remembers nothing on platforms without one yet (the user is then
// prompted on every run).
func NewStore() Store { return newPlatformStore() }
