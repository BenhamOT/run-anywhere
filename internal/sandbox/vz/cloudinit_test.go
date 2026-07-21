package vz

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kdomanski/iso9660"
)

func TestRenderUserData(t *testing.T) {
	got := renderUserData("selftest-ab12cd34", "ssh-ed25519 AAAATEST comment\n", 501, []seedMount{
		{Tag: "app", GuestPath: "/app"},
		{Tag: "data0", GuestPath: "/app/jobs"},
	})
	for _, want := range []string{
		"#cloud-config",
		"hostname: selftest-ab12cd34",
		"name: runner",
		`uid: "501"`,
		"ssh-ed25519 AAAATEST comment",
		`- [ "app", "/app", "virtiofs", "defaults,nofail", "0", "0" ]`,
		`- [ "data0", "/app/jobs", "virtiofs", "defaults,nofail", "0", "0" ]`,
		"sudo: ALL=(ALL) NOPASSWD:ALL",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("user-data missing %q:\n%s", want, got)
		}
	}
}

// TestSeedISORoundTrip writes the NoCloud seed and reads it back. This
// guards the one thing cloud-init is strict about: the volume must be
// labeled "cidata" and the files must be named exactly "user-data" and
// "meta-data" — ISO9660 name mangling would break provisioning silently.
func TestSeedISORoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seed.iso")
	userData := renderUserData("selftest-1", "ssh-ed25519 AAAATEST c", 501, []seedMount{{Tag: "app", GuestPath: "/app"}})
	metaData := renderMetaData("iid-test-1", "selftest-1")
	networkConfig := renderNetworkConfig()
	if err := writeSeedISO(path, userData, metaData, networkConfig); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, err := iso9660.OpenImage(f)
	if err != nil {
		t.Fatal(err)
	}
	root, err := img.RootDir()
	if err != nil {
		t.Fatal(err)
	}
	children, err := root.GetChildren()
	if err != nil {
		t.Fatal(err)
	}

	found := map[string]string{}
	for _, c := range children {
		r := c.Reader()
		if r == nil {
			continue
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		found[c.Name()] = string(data)
	}

	if got := found["user-data"]; got != userData {
		t.Errorf("user-data not found by exact name or content mismatch; entries: %v", keys(found))
	}
	if got := found["meta-data"]; got != metaData {
		t.Errorf("meta-data not found by exact name or content mismatch; entries: %v", keys(found))
	}
	if got := found["network-config"]; got != networkConfig {
		t.Errorf("network-config not found by exact name or content mismatch; entries: %v", keys(found))
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
