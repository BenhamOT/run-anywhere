//go:build darwin

package secrets

import (
	"fmt"
	"os/exec"
	"strings"
)

// securityBin is the macOS keychain CLI — always present, no dependency.
const securityBin = "/usr/bin/security"

func newPlatformStore() Store { return &keychainStore{} }

// keychainStore keeps each secret as a generic password item with
// service "runanywhere:<app>" and account "<name>", in the login keychain.
type keychainStore struct{}

func service(app string) string { return "runanywhere:" + app }

func (k *keychainStore) Get(app, name string) (string, error) {
	out, err := exec.Command(securityBin, "find-generic-password",
		"-s", service(app), "-a", name, "-w").Output()
	if err != nil {
		// Exit 44 (errSecItemNotFound) or any lookup failure: treat
		// as absent and fall back to prompting.
		return "", ErrNotFound
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (k *keychainStore) Set(app, name, value string) error {
	// security(1)'s -i parser is line-oriented, so a newline anywhere in the
	// value would split the add command and store a truncated secret. Refuse
	// loudly rather than corrupt silently. (name/app come from validated
	// callers; the value is the one free-form field.)
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("secret value must not contain newlines (the macOS keychain CLI cannot store a multi-line value this way)")
	}
	// The command goes via stdin (security -i) so the secret value
	// never appears in the process argument list.
	cmdLine := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n",
		securityQuote(service(app)), securityQuote(name), securityQuote(value))
	cmd := exec.Command(securityBin, "-i")
	cmd.Stdin = strings.NewReader(cmdLine)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("storing secret in keychain: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// securityQuote quotes an argument for the security(1) interactive
// command parser: double quotes with backslash escapes.
func securityQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
