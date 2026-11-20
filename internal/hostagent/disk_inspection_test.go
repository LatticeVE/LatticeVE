package hostagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectRootDisk(t *testing.T) {
	id := DiskIdentity{
		DiskID:       "00000000-0000-4000-8000-000000000001",
		VMID:         "00000000-0000-4000-8000-000000000002",
		HostID:       "00000000-0000-4000-8000-000000000003",
		PoolID:       "00000000-0000-4000-8000-000000000004",
		VMGeneration: 1,
		SizeBytes:    8 << 30,
	}
	manifest := func(identity DiskIdentity) string {
		data, err := json.Marshal(diskManifest{DiskIdentity: identity, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	wrong := id
	wrong.VMGeneration++
	for _, tc := range []struct {
		name, metadata, artifact string
		want                     DiskArtifactState
	}{
		{"missing", "", "", DiskMissing},
		{"unowned-directory", "", "-", DiskConflict},
		{"bad-manifest", "{", "-", DiskConflict},
		{"oversize-manifest", strings.Repeat(" ", 4097), "-", DiskConflict},
		{"wrong-generation", manifest(wrong), "-", DiskConflict},
		{"partial", manifest(id), "-", DiskPartial},
		{"empty-image", manifest(id), "", DiskPartial},
		{"nonempty-not-verified", manifest(id), "not necessarily a qcow2 image", DiskPresent},
		{"image-symlink", manifest(id), "symlink", DiskConflict},
		{"manifest-symlink", "symlink", "-", DiskConflict},
		{"directory-symlink", "dir-symlink", "-", DiskConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := t.TempDir()
			disk := filepath.Join(pool, id.DiskID)
			if tc.metadata == "dir-symlink" {
				if err := os.Symlink(t.TempDir(), disk); err != nil {
					t.Fatal(err)
				}
			} else if tc.name != "missing" {
				if err := os.Mkdir(disk, 0700); err != nil {
					t.Fatal(err)
				}
				for name, value := range map[string]string{"owner.json": tc.metadata, "root.qcow2": tc.artifact} {
					path := filepath.Join(disk, name)
					switch {
					case name == "owner.json" && value == "" || value == "-":
					case value == "symlink":
						if err := os.Symlink(filepath.Join(pool, "external"), path); err != nil {
							t.Fatal(err)
						}
					default:
						if err := os.WriteFile(path, []byte(value), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			root, err := os.OpenRoot(pool)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if got, err := InspectRootDisk(root, id); err != nil || got != tc.want {
				t.Fatalf("state=%q, want %q; err=%v", got, tc.want, err)
			}
			if tc.name == "missing" {
				invalid := id
				invalid.DiskID = "../outside"
				if _, err := InspectRootDisk(root, invalid); err == nil {
					t.Fatal("accepted a path as a disk ID")
				}
			}
		})
	}
}
