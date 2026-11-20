package hostagent

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserveLibvirtDiskUsers(t *testing.T) {
	const domain = "00000000-0000-4000-8000-000000000001"
	dir := t.TempDir()
	target, alias, other := filepath.Join(dir, "root.qcow2"), filepath.Join(dir, "alias.qcow2"), filepath.Join(dir, "other.qcow2")
	for _, path := range []string{target, other} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(target, alias); err != nil {
		t.Fatal(err)
	}
	source := func(path string) string {
		var output strings.Builder
		if err := xml.EscapeText(&output, []byte(path)); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`<source file="%s"/>`, output.String())
	}
	for _, tc := range []struct {
		name, disk string
		match      bool
		wantErr    bool
	}{
		{"direct", source(target), true, false},
		{"backing-alias", source(other) + "<backingStore>" + source(alias) + "</backingStore>", true, false},
		{"mirror", source(other) + "<mirror>" + source(target) + "</mirror>", true, false},
		{"other", source(other), false, false},
		{"missing-source", source(filepath.Join(dir, "missing")), false, true},
		{"relative-source", source("root.qcow2"), false, true},
		{"malformed", "<source", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(_ context.Context, args ...string) ([]byte, error) {
				switch strings.Join(args, " ") {
				case "list --uuid":
					return []byte(domain + "\n"), nil
				case "dumpxml " + domain:
					return []byte("<domain><devices><disk>" + tc.disk + "</disk></devices></domain>"), nil
				default:
					t.Fatalf("unexpected virsh command: %v", args)
					return nil, nil
				}
			}
			users, err := observeLibvirtDiskUsers(context.Background(), target, read)
			if (err != nil) != tc.wantErr || (len(users) != 0) != tc.match || (len(users) != 0 && users[0] != domain) {
				t.Fatalf("users=%v, err=%v", users, err)
			}
		})
	}
}

func TestObserveLibvirtDiskUsersReportsInventoryFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "disk")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable := errors.New("libvirt unavailable")
	_, err = observeLibvirtDiskUsers(context.Background(), f.Name(), func(context.Context, ...string) ([]byte, error) {
		return nil, unavailable
	})
	if !errors.Is(err, unavailable) {
		t.Fatalf("expected unavailable inventory, got %v", err)
	}
}
