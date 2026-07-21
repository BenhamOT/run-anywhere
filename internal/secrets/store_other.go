//go:build !darwin

package secrets

func newPlatformStore() Store { return &nullStore{} }

// nullStore is the fallback until Linux (libsecret) and Windows
// (Credential Manager) stores exist: nothing persists, so the user is
// prompted each run.
type nullStore struct{}

func (n *nullStore) Get(app, name string) (string, error) { return "", ErrNotFound }
func (n *nullStore) Set(app, name, value string) error    { return nil }
