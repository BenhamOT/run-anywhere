//go:build !darwin

package secrets

import "errors"

func newPlatformStore() Store { return &nullStore{} }

// nullStore is the fallback until Linux (libsecret) and Windows (Credential
// Manager) stores exist. Get always misses, so session secret resolution
// falls back to the environment; Set fails loudly rather than pretending to
// persist a value that would silently vanish.
type nullStore struct{}

func (n *nullStore) Get(app, name string) (string, error) { return "", ErrNotFound }

func (n *nullStore) Set(app, name, value string) error {
	return errors.New("no OS keychain integration on this platform yet — export the secret as an environment variable instead (Linux/Windows keychain stores are on the roadmap)")
}
