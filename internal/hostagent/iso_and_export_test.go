package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeISOAndUploadClient struct {
	isoBytes       []byte
	isoDownloads   int
	uploadedJobID  string
	uploadedFence  int64
	uploadedTplID  string
	uploadedBytes  []byte
}

func (f *fakeISOAndUploadClient) OpenRawTemplate(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (f *fakeISOAndUploadClient) OpenRawISO(context.Context, string) (io.ReadCloser, error) {
	f.isoDownloads++
	return io.NopCloser(bytes.NewReader(f.isoBytes)), nil
}

func (f *fakeISOAndUploadClient) UploadExportTemplate(_ context.Context, jobID string, fence int64, templateID string, src io.Reader, _ int64) error {
	data, err := io.ReadAll(src)
	if err != nil {
		return err
	}
	f.uploadedJobID = jobID
	f.uploadedFence = fence
	f.uploadedTplID = templateID
	f.uploadedBytes = data
	return nil
}

func TestRenderDomainXMLWithBootISOAndCloudInit(t *testing.T) {
	xmlBytes, err := RenderDomainXML(DomainSpec{
		VMID:         "11111111-1111-4111-8111-111111111111",
		Name:         "win-install",
		Architecture: "amd64",
		CPUs:         2,
		MemoryBytes:  4 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d1/root.qcow2",
		BootISOPath:  "/mnt/secondary/isos/22222222-2222-4222-8222-222222222222.iso",
		BootFromISO:  true,
		CloudInitISO: "/var/lib/latticeve/pools/p1/d1/cidata.iso",
	})
	if err != nil {
		t.Fatalf("RenderDomainXML: %v", err)
	}
	doc := string(xmlBytes)
	cdIdx := strings.Index(doc, `<boot dev="cdrom"></boot>`)
	hdIdx := strings.Index(doc, `<boot dev="hd"></boot>`)
	if cdIdx < 0 || hdIdx < 0 || cdIdx > hdIdx {
		t.Fatalf("expected cdrom boot before hd boot in XML:\n%s", doc)
	}
	if !strings.Contains(doc, `file="/mnt/secondary/isos/22222222-2222-4222-8222-222222222222.iso"`) ||
		!strings.Contains(doc, `dev="sda"`) || !strings.Contains(doc, `dev="sdb"`) {
		t.Fatalf("expected both boot ISO (sda) and cloud-init ISO (sdb) in XML:\n%s", doc)
	}
}

func TestEnsureBootISOSecondaryFastPathAndCacheFallback(t *testing.T) {
	isoID := "22222222-2222-4222-8222-222222222222"
	isoBytes := []byte("ISO9660-test-image-content-non-512-aligned!")
	sum := sha256.Sum256(isoBytes)
	shaHex := hex.EncodeToString(sum[:])

	secDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(secDir, "isos"), 0o755); err != nil {
		t.Fatal(err)
	}
	directISO := filepath.Join(secDir, "isos", isoID+".iso")
	if err := os.WriteFile(directISO, isoBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	client := &fakeISOAndUploadClient{isoBytes: isoBytes}
	poolDir := t.TempDir()
	exec := &VMExecutor{
		SecondaryStorageDir: secDir,
		Templates:           client,
	}
	task := catalog.HostVMTask{
		BootISOID:        isoID,
		BootISOSHA256:    shaHex,
		BootISOSizeBytes: int64(len(isoBytes)),
		BootFromISO:      true,
	}
	gotPath, err := exec.ensureBootISO(context.Background(), poolDir, task)
	if err != nil {
		t.Fatalf("fast-path ensureBootISO: %v", err)
	}
	if gotPath != directISO || client.isoDownloads != 0 {
		t.Fatalf("expected zero-copy secondary path %q (downloads=%d), got %q", directISO, client.isoDownloads, gotPath)
	}

	// Now disable SecondaryStorageDir and verify mTLS download + SHA-256 caching.
	exec.SecondaryStorageDir = ""
	exec.ISOCacheDir = filepath.Join(t.TempDir(), "iso-cache")
	gotPath, err = exec.ensureBootISO(context.Background(), poolDir, task)
	if err != nil {
		t.Fatalf("fallback ensureBootISO: %v", err)
	}
	if client.isoDownloads != 1 || filepath.Base(gotPath) != shaHex+".iso" {
		t.Fatalf("expected 1 mTLS download to %s.iso, got %q (downloads=%d)", shaHex, gotPath, client.isoDownloads)
	}
	// Second call hits cache with zero downloads.
	gotPath2, err := exec.ensureBootISO(context.Background(), poolDir, task)
	if err != nil || gotPath2 != gotPath || client.isoDownloads != 1 {
		t.Fatalf("expected cache hit (downloads=%d), got %q err=%v", client.isoDownloads, gotPath2, err)
	}
	corrupt := append([]byte(nil), isoBytes...)
	corrupt[0] ^= 0xff
	if err := os.WriteFile(gotPath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	gotPath3, err := exec.ensureBootISO(context.Background(), poolDir, task)
	if err != nil || gotPath3 != gotPath || client.isoDownloads != 2 {
		t.Fatalf("expected cache integrity redownload (downloads=%d), got %q err=%v", client.isoDownloads, gotPath3, err)
	}
	directCorrupt := append([]byte(nil), isoBytes...)
	directCorrupt[0] ^= 0xff
	if err := os.WriteFile(directISO, directCorrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	exec.SecondaryStorageDir = secDir
	gotPath4, err := exec.ensureBootISO(context.Background(), poolDir, task)
	if err != nil || gotPath4 != gotPath || client.isoDownloads != 2 {
		t.Fatalf("expected secondary mismatch fallback to verified cache (downloads=%d), got %q err=%v", client.isoDownloads, gotPath4, err)
	}
}

type fakeExportCmdRunner struct {
	rawBytes []byte
}

func (f fakeExportCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "qemu-img" && len(args) >= 6 && args[0] == "convert" {
		return nil, os.WriteFile(args[len(args)-1], f.rawBytes, 0o600)
	}
	return nil, nil
}

type fakeExportLibvirtRunner struct {
	state string
}

func (f fakeExportLibvirtRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "domstate" {
		return []byte(f.state + "\n"), nil
	}
	return nil, nil
}

func TestStorageVMExportTemplate(t *testing.T) {
	poolDir := t.TempDir()
	poolRoot, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer poolRoot.Close()

	poolID := "11111111-1111-4111-8111-111111111111"
	projectID := "22222222-2222-4222-8222-222222222222"
	vmID := "33333333-3333-4333-8333-333333333333"
	diskID := "44444444-4444-4444-8444-444444444444"
	tplID := "55555555-5555-4555-8555-555555555555"
	jobID := "66666666-6666-4666-8666-666666666666"

	diskDir := filepath.Join(poolDir, "projects", projectID, diskID)
	if err := os.MkdirAll(diskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(diskDir, "root.qcow2"), []byte("fake-qcow2"), 0o600); err != nil {
		t.Fatal(err)
	}

	rawImg := bytes.Repeat([]byte("A"), 4096)
	client := &fakeISOAndUploadClient{}
	exec := &VMExecutor{
		Pools:     map[string]*os.Root{poolID: poolRoot},
		PoolPaths: map[string]string{poolID: poolDir},
		Libvirt:   NewLibvirtManager(fakeExportLibvirtRunner{state: "running"}),
		Templates: client,
		Runner:    fakeExportCmdRunner{rawBytes: rawImg},
	}
	task := catalog.HostVMTask{
		JobID:        jobID,
		FencingToken: 7,
		Storage: &catalog.HostStorageTask{
			Kind:          "vm_export_template",
			ProjectID:     projectID,
			VMID:          vmID,
			Runtime:       "libvirt",
			StoragePoolID: poolID,
			PoolPath:      poolDir,
			RootDiskID:    diskID,
			TemplateID:    tplID,
		},
	}

	// Must reject running VM.
	if _, err := exec.ExecuteWithResult(context.Background(), task); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("expected stopped-VM guard error, got %v", err)
	}
	exec.Libvirt = NewLibvirtManager(fakeExportLibvirtRunner{state: "blocked"})
	if _, err := exec.ExecuteWithResult(context.Background(), task); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("expected blocked-VM guard error, got %v", err)
	}

	// Shut off VM exports and uploads raw image cleanly.
	exec.Libvirt = NewLibvirtManager(fakeExportLibvirtRunner{state: "shut off"})
	if _, err := exec.ExecuteWithResult(context.Background(), task); err != nil {
		t.Fatalf("ExecuteWithResult(vm_export_template): %v", err)
	}
	if client.uploadedJobID != jobID || client.uploadedFence != 7 || client.uploadedTplID != tplID || !bytes.Equal(client.uploadedBytes, rawImg) {
		t.Fatalf("unexpected upload metadata: job=%s fence=%d tpl=%s bytes=%d", client.uploadedJobID, client.uploadedFence, client.uploadedTplID, len(client.uploadedBytes))
	}
}

func TestStorageVMExportTemplateFirecrackerRootfs(t *testing.T) {
	poolDir := t.TempDir()
	poolRoot, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer poolRoot.Close()

	poolID := "11111111-1111-4111-8111-111111111111"
	projectID := "22222222-2222-4222-8222-222222222222"
	vmID := "33333333-3333-4333-8333-333333333333"
	diskID := "44444444-4444-4444-8444-444444444444"
	tplID := "55555555-5555-4555-8555-555555555555"
	jobID := "66666666-6666-4666-8666-666666666666"
	runDir := t.TempDir()

	diskDir := filepath.Join(poolDir, "projects", projectID, diskID)
	if err := os.MkdirAll(diskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rootfs := bytes.Repeat([]byte("F"), 4096)
	if err := os.WriteFile(filepath.Join(diskDir, "rootfs.ext4"), rootfs, 0o600); err != nil {
		t.Fatal(err)
	}
	client := &fakeISOAndUploadClient{}
	exec := &VMExecutor{
		Pools:       map[string]*os.Root{poolID: poolRoot},
		PoolPaths:   map[string]string{poolID: poolDir},
		Firecracker: &FirecrackerManager{RunDir: runDir},
		Templates:   client,
	}
	task := catalog.HostVMTask{
		JobID:        jobID,
		FencingToken: 8,
		Storage: &catalog.HostStorageTask{
			Kind:          "vm_export_template",
			ProjectID:     projectID,
			VMID:          vmID,
			Runtime:       "firecracker",
			StoragePoolID: poolID,
			PoolPath:      poolDir,
			RootDiskID:    diskID,
			TemplateID:    tplID,
		},
	}
	if _, err := exec.ExecuteWithResult(context.Background(), task); err != nil {
		t.Fatalf("ExecuteWithResult(firecracker vm_export_template): %v", err)
	}
	if client.uploadedTplID != tplID || !bytes.Equal(client.uploadedBytes, rootfs) {
		t.Fatalf("unexpected firecracker export: tpl=%s bytes=%d", client.uploadedTplID, len(client.uploadedBytes))
	}
	socketPath := filepath.Join(runDir, strings.ToLower(vmID)+".sock")
	if err := os.WriteFile(socketPath, []byte("running"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.ExecuteWithResult(context.Background(), task); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("expected running firecracker guard error, got %v", err)
	}
}

func TestExportTemplateFromSnapshotWhileVMRunningAndDirectVMClone(t *testing.T) {
	poolDir := t.TempDir()
	poolRoot, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer poolRoot.Close()

	runDir := t.TempDir()
	poolID := "11111111-1111-4111-8111-111111111111"
	projectID := "22222222-2222-4222-8222-222222222222"
	srcVMID := "33333333-3333-4333-8333-333333333333"
	dstVMID := "44444444-4444-4444-8444-444444444444"
	srcDiskID := "55555555-5555-4555-8555-555555555555"
	dstDiskID := "66666666-6666-4666-8666-666666666666"
	snapID := "77777777-7777-4777-8777-777777777777"
	tplID := "88888888-8888-4888-8888-888888888888"
	jobID := "99999999-9999-4999-8999-999999999999"

	// Create source Firecracker rootfs + immutable snapshot artifact.
	srcDiskDir := filepath.Join(poolDir, "projects", projectID, srcDiskID)
	if err := os.MkdirAll(srcDiskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rootfs := bytes.Repeat([]byte("S"), 4096)
	if err := os.WriteFile(filepath.Join(srcDiskDir, "rootfs.ext4"), rootfs, 0o600); err != nil {
		t.Fatal(err)
	}
	snapKey, err := storageDiskKey(catalog.HostStorageDisk{Kind: "root", DiskID: srcDiskID})
	if err != nil {
		t.Fatal(err)
	}
	snapPath, err := vmSnapshotArtifactPath(poolDir, projectID, snapID, snapKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(snapPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapPath, rootfs, 0o600); err != nil {
		t.Fatal(err)
	}
	// Mark live Firecracker VM as running — snapshot export MUST still succeed.
	if err := os.WriteFile(filepath.Join(runDir, srcVMID+".sock"), []byte("running"), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &fakeISOAndUploadClient{}
	exec := &VMExecutor{
		HostID:      "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Pools:       map[string]*os.Root{poolID: poolRoot},
		PoolPaths:   map[string]string{poolID: poolDir},
		Firecracker: &FirecrackerManager{RunDir: runDir},
		Templates:   client,
	}

	exportTask := catalog.HostVMTask{
		JobID:        jobID,
		FencingToken: 3,
		Storage: &catalog.HostStorageTask{
			Kind:             "vm_export_template",
			ProjectID:        projectID,
			VMID:             srcVMID,
			Runtime:          "firecracker",
			StoragePoolID:    poolID,
			PoolPath:         poolDir,
			SourceSnapshotID: snapID,
			RootDiskID:       srcDiskID,
			TemplateID:       tplID,
			Disks: []catalog.HostStorageDisk{{
				Kind: "root", DiskID: srcDiskID, Format: "raw", SizeBytes: 4096, StoragePoolID: poolID, PoolPath: poolDir,
			}},
		},
	}
	if _, err := exec.ExecuteWithResult(context.Background(), exportTask); err != nil {
		t.Fatalf("ExecuteWithResult(snapshot vm_export_template while running): %v", err)
	}
	if client.uploadedTplID != tplID || !bytes.Equal(client.uploadedBytes, rootfs) {
		t.Fatalf("unexpected snapshot export: tpl=%s bytes=%d", client.uploadedTplID, len(client.uploadedBytes))
	}

	// Direct vm_clone must reject running Firecracker source VM.
	cloneTask := catalog.HostVMTask{
		JobID:        jobID,
		FencingToken: 4,
		Storage: &catalog.HostStorageTask{
			Kind:       "vm_clone",
			ProjectID:  projectID,
			SourceVMID: srcVMID,
			VMID:       dstVMID,
			Runtime:    "firecracker",
			Disks:      []catalog.HostStorageDisk{{Kind: "root", DiskID: srcDiskID, Format: "raw", SizeBytes: 4096, StoragePoolID: poolID, PoolPath: poolDir}},
			TargetDisks: []catalog.HostStorageDisk{{Kind: "root", DiskID: dstDiskID, Format: "raw", SizeBytes: 4096, StoragePoolID: poolID, PoolPath: poolDir}},
		},
	}
	if _, err := exec.ExecuteWithResult(context.Background(), cloneTask); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("expected running firecracker clone error, got %v", err)
	}

	// Stop source VM -> direct vm_clone copies rootfs and writes owner.json for dstVMID.
	_ = os.Remove(filepath.Join(runDir, srcVMID+".sock"))
	if _, err := exec.ExecuteWithResult(context.Background(), cloneTask); err != nil {
		t.Fatalf("ExecuteWithResult(vm_clone): %v", err)
	}
	clonedRoot := filepath.Join(poolDir, "projects", projectID, dstDiskID, "rootfs.ext4")
	gotBytes, err := os.ReadFile(clonedRoot)
	if err != nil || !bytes.Equal(gotBytes, rootfs) {
		t.Fatalf("cloned rootfs mismatch: err=%v len=%d", err, len(gotBytes))
	}
	ownerRaw, err := os.ReadFile(filepath.Join(poolDir, "projects", projectID, dstDiskID, "owner.json"))
	if err != nil || !strings.Contains(string(ownerRaw), dstVMID) {
		t.Fatalf("owner.json missing dstVMID: err=%v content=%s", err, string(ownerRaw))
	}
}
