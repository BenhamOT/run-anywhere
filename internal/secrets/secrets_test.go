//go:build darwin

package secrets

import (
	"os"
	"os/exec"
	"testing"
)

func TestSecurityQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", `"plain"`},
		{`with"quote`, `"with\"quote"`},
		{`back\slash`, `"back\\slash"`},
		{"sk-ant-key123", `"sk-ant-key123"`},
	}
	for _, c := range cases {
		if got := securityQuote(c.in); got != c.want {
			t.Errorf("securityQuote(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestKeychainRoundTrip talks to the real login keychain; opt in with
// RUNANYWHERE_KEYCHAIN_TEST=1 (CI machines may lack an unlocked keychain).
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("RUNANYWHERE_KEYCHAIN_TEST") != "1" {
		t.Skip("set RUNANYWHERE_KEYCHAIN_TEST=1 to run against the real keychain")
	}
	const app, name, value = "test-roundtrip", "TEST_SECRET", "v4lue'\"x"
	s := NewStore()
	t.Cleanup(func() {
		exec.Command(securityBin, "delete-generic-password", "-s", service(app), "-a", name).Run()
	})

	if _, err := s.Get(app, name); err != ErrNotFound {
		t.Fatalf("Get before Set: err = %v, want ErrNotFound", err)
	}
	if err := s.Set(app, name, value); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(app, name)
	if err != nil {
		t.Fatal(err)
	}
	if got != value {
		t.Errorf("Get = %q, want %q", got, value)
	}
	// Set again must overwrite, not error (-U flag).
	if err := s.Set(app, name, "updated"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(app, name); got != "updated" {
		t.Errorf("Get after update = %q", got)
	}
}
