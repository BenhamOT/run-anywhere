package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"runanywhere/internal/secrets"
)

// LocalAppID is the keychain scope for a local repo dir, so a secret
// stored once for a checkout is available to every session on it.
func LocalAppID(repoDir string) string {
	return "local-" + filepath.Base(repoDir)
}

// ResolveSecrets looks up each named secret for a session: the per-app
// keychain entry first, then the calling process's environment. Values
// stay in memory; sessions never prompt (they are driven by agents), so a
// missing required value is an actionable error instead of a hang.
func ResolveSecrets(store secrets.Store, appID string, names []string) (map[string]string, error) {
	values := map[string]string{}
	var missing []string
	for _, name := range names {
		if v, err := store.Get(appID, name); err == nil {
			values[name] = v
			continue
		}
		if v := os.Getenv(name); v != "" {
			values[name] = v
			continue
		}
		missing = append(missing, name)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no value for secret(s) %s: not in the keychain for %s and not exported in the environment — export them before starting the session", strings.Join(missing, ", "), appID)
	}
	return values, nil
}
