package hostagent

import (
	"encoding/binary"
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
	validImage := func(change func([]byte)) string {
		header := make([]byte, 512)
		copy(header, "QFI\xfb")
		binary.BigEndian.PutUint32(header[4:8], 3)
		binary.BigEndian.PutUint32(header[20:24], 9)
		binary.BigEndian.PutUint64(header[24:32], uint64(id.SizeBytes))
		binary.BigEndian.PutUint32(header[96:100], 4)
		binary.BigEndian.PutUint32(header[100:104], 104)
		if change != nil {
			change(header)
		}
		return string(header)
	}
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
		{"invalid-image", manifest(id), strings.Repeat("x", 512), DiskInvalidImage},
		{"truncated-image", manifest(id), validImage(nil)[:80], DiskInvalidImage},
		{"wrong-size", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint64(h[24:32], 1024) }), DiskInvalidImage},
		{"backing-file", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint64(h[8:16], 128) }), DiskInvalidImage},
		{"external-data", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint64(h[72:80], 4) }), DiskInvalidImage},
		{"dirty", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint64(h[72:80], 1) }), DiskInvalidImage},
		{"misaligned-header", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint32(h[100:104], 105) }), DiskInvalidImage},
		{"v2-unverified", manifest(id), validImage(func(h []byte) { binary.BigEndian.PutUint32(h[4:8], 2) }), DiskPresent},
		{"header-valid-but-unverified", manifest(id), validImage(nil), DiskPresent},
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
