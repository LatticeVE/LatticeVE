package hostagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

type dataVolumeRunner struct {
	resizes [][]string
}

func (r *dataVolumeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "qemu-img" || len(args) == 0 {
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	switch args[0] {
	case "info":
		return []byte(`{"virtual-size": 1048576}`), nil
	case "resize":
		copied := append([]string(nil), args...)
		r.resizes = append(r.resizes, copied)
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected qemu-img command %v", args)
	}
}

func TestEnsureDataVolumeResizesExistingQcow2(t *testing.T) {
	poolDir := t.TempDir()
	pool, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	const projectID = "00000000-0000-4000-8000-000000000010"
	const poolID = "00000000-0000-4000-8000-000000000020"
	const volumeID = "00000000-0000-4000-8000-000000000030"
	path := filepath.Join(poolDir, "projects", projectID, "volumes", volumeID, "data.qcow2")
	if err := os.MkdirAll(filepath.Dir(path), 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("qcow2"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &dataVolumeRunner{}
	executor := &VMExecutor{
		Pools:     map[string]*os.Root{poolID: pool},
		PoolPaths: map[string]string{poolID: poolDir},
		Runner:    runner,
	}
	got, err := executor.ensureDataVolume(context.Background(), projectID, catalog.HostVMVolume{
		VolumeID:      volumeID,
		StoragePoolID: poolID,
		SizeBytes:     2 << 20,
		Format:        "qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("path = %q, want %q", got, path)
	}
	if len(runner.resizes) != 1 {
		t.Fatalf("resize calls = %v, want 1", runner.resizes)
	}
	args := runner.resizes[0]
	if strings.Join(args[:4], " ") != "resize -f qcow2 "+path || args[len(args)-1] != "2097152" {
		t.Fatalf("unexpected resize args: %v", args)
	}
}
