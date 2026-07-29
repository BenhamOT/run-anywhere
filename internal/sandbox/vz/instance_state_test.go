package vz

import (
	"os"
	"testing"
	"time"
)

func TestMetaRoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := &instanceMeta{
		Hostname:   "session-box-ab12cd34",
		InstanceID: "iid-runanywhere-0011223344556677",
		MAC:        "0a:1b:2c:3d:4e:5f",
		Mounts:     []seedMount{{Tag: "app", GuestPath: "/app"}},
		Created:    time.Now().Truncate(time.Second).UTC(),
	}
	if err := writeMeta(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := readMeta(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The hostname and MAC are what a re-attach boots with: they are the
	// two identifiers the DHCP lease is found by, and they have to stay
	// in step, so a round-trip that lost either would silently break the
	// next boot.
	if got.Hostname != want.Hostname || got.InstanceID != want.InstanceID || got.MAC != want.MAC {
		t.Errorf("identity round-trip = %+v, want %+v", got, want)
	}
	if !sameMounts(got.Mounts, want.Mounts) {
		t.Errorf("mounts round-trip = %+v, want %+v", got.Mounts, want.Mounts)
	}
	if !got.Created.Equal(want.Created) {
		t.Errorf("created round-trip = %v, want %v", got.Created, want.Created)
	}
}

func TestReadMetaRejectsUnusableState(t *testing.T) {
	dir := t.TempDir()
	if _, err := readMeta(dir); err == nil {
		t.Error("readMeta accepted a directory with no metadata")
	}
	if err := os.WriteFile(metaPath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeta(dir); err == nil {
		t.Error("readMeta accepted corrupt metadata")
	}
	// A record with no hostname cannot be booted from: the guest would
	// come up unfindable in the lease table.
	if err := os.WriteFile(metaPath(dir), []byte(`{"instance_id":"iid-x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeta(dir); err == nil {
		t.Error("readMeta accepted metadata with no hostname")
	}
}

func TestSameMounts(t *testing.T) {
	app := []seedMount{{Tag: "app", GuestPath: "/app"}}
	appData := []seedMount{{Tag: "app", GuestPath: "/app"}, {Tag: "data0", GuestPath: "/data"}}
	if !sameMounts(app, []seedMount{{Tag: "app", GuestPath: "/app"}}) {
		t.Error("identical mount sets compared unequal")
	}
	if sameMounts(app, appData) {
		t.Error("an added share compared equal — the guest fstab would not have it")
	}
	// Tags are positional (data0, data1, …), so a reordering really is a
	// different guest fstab rather than the same one spelled differently.
	swapped := []seedMount{appData[1], appData[0]}
	if sameMounts(appData, swapped) {
		t.Error("reordered mounts compared equal")
	}
	if sameMounts(app, nil) {
		t.Error("an empty mount set compared equal to a share")
	}
}
