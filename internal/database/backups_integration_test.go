package database

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/catalog"
)

// TestBackupsAndVMClonePostgres exercises backup targets, credential hydration
// on ClaimHostVMTask, VM/volume backup create/restore (same-zone & cross-zone),
// backup policy retention pruning, backup deletion, and direct VM cloning
// (stopped and running KVM with quiesce and attached data volumes).
func TestBackupsAndVMClonePostgres(t *testing.T) {
	dsn := os.Getenv("LATTICEVE_TEST_BACKUPS_DATABASE_URL")
	if dsn == "" {
		t.Skip("LATTICEVE_TEST_BACKUPS_DATABASE_URL not set")
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "backups-integration-test-secret-key")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	var db string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil || db != "latticeve_backups_disposable_test" {
		t.Fatalf("dedicated latticeve_backups_disposable_test database required (got %q): %v", db, err)
	}
	if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS latticeve CASCADE"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal("Migrate:", err)
	}

	store := NewCatalog(pool)
	actor := catalog.Principal{Issuer: "https://issuer.example", Subject: "backup-it-admin", Type: "user"}

	// Create two zones for same-zone and cross-zone restore coverage.
	zoneA, err := store.CreateZone(ctx, "zone-a", "")
	if err != nil {
		t.Fatal("CreateZone A:", err)
	}
	zoneB, err := store.CreateZone(ctx, "zone-b", "")
	if err != nil {
		t.Fatal("CreateZone B:", err)
	}
	account, err := store.CreateAccount(ctx, "backup-it-acct")
	if err != nil {
		t.Fatal("CreateAccount:", err)
	}
	project, err := store.CreateProject(ctx, account.ID, "backup-it-proj", map[string]int64{
		"instances": 20, "vcpus": 64, "memory_bytes": 128 << 30, "storage_bytes": 200 << 30,
	})
	if err != nil {
		t.Fatal("CreateProject:", err)
	}
	// Grant actor project_admin membership so authorizeVMCreate passes.
	principalID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state)
		VALUES ($1, $2, $3, 'user', 'active')`, principalID, actor.Issuer, actor.Subject); err != nil {
		t.Fatal("insert principal:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.system_role_bindings (principal_id, role)
		VALUES ($1, 'system_admin')`, principalID); err != nil {
		t.Fatal("insert system role binding:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_role_bindings (project_id, principal_id, role)
		VALUES ($1, $2, 'project_admin')`, project.ID, principalID); err != nil {
		t.Fatal("insert project role binding:", err)
	}

	// Create pools and enroll one enabled host in each zone.
	poolA, err := store.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zoneA.ID, Name: "pool-a", Backend: "directory", CapacityBytes: 200 << 30,
	})
	if err != nil {
		t.Fatal("CreateStoragePool A:", err)
	}
	poolB, err := store.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zoneB.ID, Name: "pool-b", Backend: "directory", CapacityBytes: 200 << 30,
	})
	if err != nil {
		t.Fatal("CreateStoragePool B:", err)
	}

	enrollHost := func(zoneID, name, addr, poolID, localPath string, seedByte byte) (catalog.Host, [32]byte) {
		t.Helper()
		h, _, tok, err := store.CreateHostAndEnrollment(ctx, catalog.HostSpec{
			ZoneID: zoneID, Name: name, ManagementAddress: addr,
		})
		if err != nil {
			t.Fatalf("CreateHostAndEnrollment %s: %v", name, err)
		}
		fp := sha256.Sum256([]byte{seedByte, 1, 2, 3})
		if err := store.ConsumeHostEnrollment(ctx, tok, h.ID, fp[:], "serial-"+name, time.Now().Add(24*time.Hour)); err != nil {
			t.Fatalf("ConsumeHostEnrollment %s: %v", name, err)
		}
		hb := catalog.HostHeartbeat{
			CPUs: 16, MemoryBytes: 64 << 30, AgentVersion: "0.7.0-test",
			Architecture: "amd64", KVMAvailable: true, LibvirtVersion: "libvirt 10.0",
			StoragePools: []catalog.HostStoragePoolReport{{
				PoolID: poolID, LocalPath: localPath,
				CapacityBytes: 200 << 30, AvailableBytes: 180 << 30, Reachable: true,
			}},
		}
		if _, err := store.RecordHostHeartbeat(ctx, h.ID, fp[:], hb); err != nil {
			t.Fatalf("RecordHostHeartbeat %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state = 'enabled' WHERE id = $1`, h.ID); err != nil {
			t.Fatalf("enable host %s: %v", name, err)
		}
		return h, fp
	}

	hostA, fpA := enrollHost(zoneA.ID, "host-a", "10.70.0.11", poolA.ID, "/var/lib/latticeve/pools/a", 0xAA)
	hostB, fpB := enrollHost(zoneB.ID, "host-b", "10.70.0.12", poolB.ID, "/var/lib/latticeve/pools/b", 0xBB)

	// Network offerings, VPCs, and routed networks in both zones.
	vpcA, err := store.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: project.ID, ZoneID: zoneA.ID, Name: "vpc-a", CIDR: "10.71.0.0/16",
	})
	if err != nil {
		t.Fatal("CreateVPC A:", err)
	}
	vpcB, err := store.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: project.ID, ZoneID: zoneB.ID, Name: "vpc-b", CIDR: "10.72.0.0/16",
	})
	if err != nil {
		t.Fatal("CreateVPC B:", err)
	}
	netOff, err := store.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		Name: "routed-it", Topology: "routed", IPv4Enabled: true, DHCP4Enabled: true,
	})
	if err != nil {
		t.Fatal("CreateNetworkOffering:", err)
	}
	netA, err := store.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: project.ID, ZoneID: zoneA.ID, OfferingID: netOff.ID, VPCID: vpcA.ID,
		Name: "net-a", IPv4CIDR: "10.71.0.0/24", IPv4Gateway: "10.71.0.1",
	})
	if err != nil {
		t.Fatal("CreateNetwork A:", err)
	}
	netB, err := store.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: project.ID, ZoneID: zoneB.ID, OfferingID: netOff.ID, VPCID: vpcB.ID,
		Name: "net-b", IPv4CIDR: "10.72.0.0/24", IPv4Gateway: "10.72.0.1",
	})
	if err != nil {
		t.Fatal("CreateNetwork B:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.vpcs SET state = 'ready', observed_generation = desired_generation WHERE id IN ($1, $2)`, vpcA.ID, vpcB.ID); err != nil {
		t.Fatal("mark VPCs ready:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.networks SET state = 'ready', observed_generation = desired_generation WHERE id IN ($1, $2)`, netA.ID, netB.ID); err != nil {
		t.Fatal("mark networks ready:", err)
	}

	// Offering and verified raw template.
	offering, err := store.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		Name: "it-small", CPUs: 2, MemoryBytes: 2 << 30, RootDiskBytes: 10 << 30,
	})
	if err != nil {
		t.Fatal("CreateVMOffering:", err)
	}
	tpl, err := store.CreateTemplate(ctx, catalog.TemplateSpec{
		Name: "it-ubuntu", ImageRef: "https://example.invalid/ubuntu.raw",
		OSType: "linux", Format: "raw", Architecture: "amd64",
		MinimumCPUs: 1, MinimumMemoryBytes: 1 << 30,
	})
	if err != nil {
		t.Fatal("CreateTemplate:", err)
	}
	rawDigest := sha256.Sum256([]byte("verified-template-image"))
	if err := store.RecordVerifiedRawTemplate(ctx, tpl.ID, 512<<20, rawDigest, "", ""); err != nil {
		t.Fatal("RecordVerifiedRawTemplate:", err)
	}

	// Helper to claim and complete a VM task on hostA.
	createAndBootVM := func(name, idempKey string, stopAfter bool) catalog.VM {
		t.Helper()
		vm, _, err := store.CreateVM(ctx, actor, project.ID, catalog.VMCreateSpec{
			Name: name, TemplateID: tpl.ID, OfferingID: offering.ID, NetworkID: netA.ID,
			StoragePoolID: poolA.ID, IdempotencyKey: idempKey,
		})
		if err != nil {
			t.Fatalf("CreateVM %s: %v", name, err)
		}
		task, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
		if err != nil || !ok || task.Action != "create" || task.VMID != vm.ID {
			t.Fatalf("ClaimHostVMTask create %s = (%#v, %t, %v)", name, task, ok, err)
		}
		if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], task.JobID, task.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask create %s: %v", name, err)
		}
		if stopAfter {
			if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'stopped' WHERE id = $1`, vm.ID); err != nil {
				t.Fatalf("set VM %s stopped: %v", name, err)
			}
		} else {
			if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running' WHERE id = $1`, vm.ID); err != nil {
				t.Fatalf("set VM %s running: %v", name, err)
			}
		}
		return vm
	}

	runningVM := createAndBootVM("vm-running", "bk-it-vm-running", false)
	stoppedVM := createAndBootVM("vm-stopped", "bk-it-vm-stopped", true)

	// Attach a data volume to runningVM.
	dataVol, err := store.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: project.ID, ZoneID: zoneA.ID, StoragePoolID: poolA.ID,
		Name: "vol-data", SizeBytes: 2 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatal("CreateVolume:", err)
	}
	if _, err := store.AttachVolume(ctx, project.ID, dataVol.ID, runningVM.ID, "vdb"); err != nil {
		t.Fatal("AttachVolume:", err)
	}
	attachTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || attachTask.Action != "volume_attach" {
		t.Fatalf("ClaimHostVMTask volume_attach = (%#v, %t, %v)", attachTask, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], attachTask.JobID, attachTask.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask volume_attach:", err)
	}

	// 1. Backup targets (NFS + encrypted S3 round-trip).
	nfsDir := t.TempDir()
	nfsTarget, err := store.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name: "nfs-it", Kind: "nfs", IsDefault: true,
		NFSServer: "10.70.0.50", NFSExportPath: "/export/backups", NFSLocalPath: nfsDir,
	})
	if err != nil {
		t.Fatal("CreateBackupTarget NFS:", err)
	}
	s3Target, err := store.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name: "s3-it", Kind: "s3",
		S3Endpoint: "https://s3.internal.example:9000", S3Region: "us-east-1",
		S3Bucket: "latticeve-backups", S3Prefix: "lab",
		S3AccessKeyID: "AKIAEXAMPLE", S3SecretAccessKey: "super-secret-s3-key",
	})
	if err != nil {
		t.Fatal("CreateBackupTarget S3:", err)
	}
	creds, err := store.GetBackupTargetCredentials(ctx, s3Target.ID)
	if err != nil {
		t.Fatal("GetBackupTargetCredentials S3:", err)
	}
	if creds.S3SecretAccessKey != "super-secret-s3-key" {
		t.Fatalf("S3 secret mismatch: got %q", creds.S3SecretAccessKey)
	}
	// Verify DB column is encrypted with enc:v2: prefix.
	var storedEnc string
	if err := pool.QueryRow(ctx, `SELECT s3_secret_access_key_enc FROM latticeve.backup_targets WHERE id = $1`, s3Target.ID).Scan(&storedEnc); err != nil {
		t.Fatal("read encrypted secret column:", err)
	}
	if !strings.HasPrefix(storedEnc, encryptedTextSecretV2Prefix) {
		t.Fatalf("expected enc:v2: prefix, got %q", storedEnc)
	}

	// 2. Create VM backup on S3 target -> verify ClaimHostVMTask hydrates secret -> complete -> ready.
	vmBackup, err := store.CreateBackup(ctx, actor, catalog.BackupCreateSpec{
		ProjectID: project.ID, BackupTargetID: s3Target.ID,
		SourceType: "vm", SourceID: runningVM.ID, Name: "vm-bk-1", Quiesce: true,
	})
	if err != nil {
		t.Fatal("CreateBackup VM:", err)
	}
	bkTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || bkTask.Action != "backup_create" || bkTask.Storage == nil {
		t.Fatalf("ClaimHostVMTask backup_create = (%#v, %t, %v)", bkTask, ok, err)
	}
	if bkTask.Storage.BackupTarget == nil || bkTask.Storage.BackupTarget.S3SecretAccessKey != "super-secret-s3-key" {
		t.Fatalf("ClaimHostVMTask did not hydrate S3 credentials: %#v", bkTask.Storage.BackupTarget)
	}
	if !bkTask.Storage.Quiesce {
		t.Fatalf("expected quiesce=true on running KVM VM backup task")
	}
	bkDigest := strings.Repeat("a", 64)
	if err := store.CompleteHostVMTaskWithBackupResult(ctx, hostA.ID, fpA[:], bkTask.JobID, bkTask.FencingToken, "", &catalog.HostBackupResult{
		SizeBytes: 1234567, SHA256: bkDigest,
	}); err != nil {
		t.Fatal("CompleteHostVMTaskWithBackupResult VM:", err)
	}
	vmBackup, err = store.GetBackup(ctx, project.ID, vmBackup.ID)
	if err != nil || vmBackup.State != "ready" || vmBackup.SizeBytes != 1234567 || vmBackup.SHA256 != bkDigest {
		t.Fatalf("VM backup after complete = %#v, err=%v", vmBackup, err)
	}

	// Create volume backup on default NFS target.
	volBackup, err := store.CreateBackup(ctx, actor, catalog.BackupCreateSpec{
		ProjectID: project.ID, BackupTargetID: nfsTarget.ID,
		SourceType: "volume", SourceID: dataVol.ID, Name: "vol-bk-1",
	})
	if err != nil {
		t.Fatal("CreateBackup volume:", err)
	}
	volBkTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || volBkTask.Action != "backup_create" || volBkTask.Storage == nil {
		t.Fatalf("ClaimHostVMTask volume backup_create = (%#v, %t, %v)", volBkTask, ok, err)
	}
	if err := store.CompleteHostVMTaskWithBackupResult(ctx, hostA.ID, fpA[:], volBkTask.JobID, volBkTask.FencingToken, "", &catalog.HostBackupResult{
		SizeBytes: 2048, SHA256: strings.Repeat("b", 64),
	}); err != nil {
		t.Fatal("CompleteHostVMTaskWithBackupResult volume:", err)
	}

	// 3. Restore VM same-zone, restore VM cross-zone, restore volume.
	sameZoneRes, err := store.RestoreBackup(ctx, actor, catalog.BackupRestoreSpec{
		ProjectID: project.ID, BackupID: vmBackup.ID, Name: "vm-restored-same",
		ZoneID: zoneA.ID, StoragePoolID: poolA.ID, NetworkID: netA.ID, OfferingID: offering.ID,
	})
	if err != nil || sameZoneRes.VM == nil {
		t.Fatalf("RestoreBackup same-zone = (%#v, %v)", sameZoneRes, err)
	}
	restoreTaskA, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || restoreTaskA.Action != "backup_restore" {
		t.Fatalf("ClaimHostVMTask restore same-zone = (%#v, %t, %v)", restoreTaskA, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], restoreTaskA.JobID, restoreTaskA.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask restore same-zone:", err)
	}

	crossZoneRes, err := store.RestoreBackup(ctx, actor, catalog.BackupRestoreSpec{
		ProjectID: project.ID, BackupID: vmBackup.ID, Name: "vm-restored-cross",
		ZoneID: zoneB.ID, HostID: hostB.ID, StoragePoolID: poolB.ID, NetworkID: netB.ID, OfferingID: offering.ID,
	})
	if err != nil || crossZoneRes.VM == nil {
		t.Fatalf("RestoreBackup cross-zone = (%#v, %v)", crossZoneRes, err)
	}
	restoreTaskB, ok, err := store.ClaimHostVMTask(ctx, hostB.ID, fpB[:], time.Minute)
	if err != nil || !ok || restoreTaskB.Action != "backup_restore" || restoreTaskB.Storage == nil || restoreTaskB.Storage.StoragePoolID != poolB.ID {
		t.Fatalf("ClaimHostVMTask restore cross-zone = (%#v, %t, %v)", restoreTaskB, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostB.ID, fpB[:], restoreTaskB.JobID, restoreTaskB.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask restore cross-zone:", err)
	}

	volRestoreRes, err := store.RestoreBackup(ctx, actor, catalog.BackupRestoreSpec{
		ProjectID: project.ID, BackupID: volBackup.ID, Name: "vol-restored",
		ZoneID: zoneA.ID, StoragePoolID: poolA.ID,
	})
	if err != nil || volRestoreRes.Volume == nil {
		t.Fatalf("RestoreBackup volume = (%#v, %v)", volRestoreRes, err)
	}
	volRestoreTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || volRestoreTask.Action != "backup_restore" {
		t.Fatalf("ClaimHostVMTask volume restore = (%#v, %t, %v)", volRestoreTask, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], volRestoreTask.JobID, volRestoreTask.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask volume restore:", err)
	}

	// 4. Backup policy with retention_count=1 triggers pruning of older ready backup.
	policy, err := store.CreateBackupPolicy(ctx, catalog.BackupPolicySpec{
		ProjectID: project.ID, Name: "daily-policy", SourceType: "vm", SourceID: stoppedVM.ID,
		BackupTargetID: nfsTarget.ID, IntervalMinutes: 60, RetentionCount: 1, RetentionDays: 30,
	})
	if err != nil {
		t.Fatal("CreateBackupPolicy:", err)
	}
	completePolicyRun := func() catalog.Backup {
		t.Helper()
		b, err := store.RunBackupPolicyNow(ctx, actor, project.ID, policy.ID)
		if err != nil {
			t.Fatalf("RunBackupPolicyNow: %v", err)
		}
		tk, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
		if err != nil || !ok || tk.Action != "backup_create" {
			t.Fatalf("claim policy backup_create = (%#v, %t, %v)", tk, ok, err)
		}
		if err := store.CompleteHostVMTaskWithBackupResult(ctx, hostA.ID, fpA[:], tk.JobID, tk.FencingToken, "", &catalog.HostBackupResult{
			SizeBytes: 4096, SHA256: strings.Repeat("c", 64),
		}); err != nil {
			t.Fatalf("complete policy backup_create: %v", err)
		}
		return b
	}
	bk1 := completePolicyRun()
	// Backdate first backup so pruning order is deterministic.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.backups SET created_at = now() - interval '2 hours' WHERE id = $1`, bk1.ID); err != nil {
		t.Fatal(err)
	}
	_ = completePolicyRun()
	// Trigger one more policy run so prunePolicyBackups sees both ready backups and deletes bk1.
	_ = completePolicyRun()

	// Drain any queued backup_delete task created by pruning.
	bk1After, err := store.GetBackup(ctx, project.ID, bk1.ID)
	if err != nil {
		t.Fatal("GetBackup bk1:", err)
	}
	if bk1After.State != "deleting" && bk1After.State != "deleted" {
		t.Fatalf("expected pruned backup bk1 to be deleting/deleted, got %q", bk1After.State)
	}
	for {
		tk, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
		if err != nil {
			t.Fatal("drain task:", err)
		}
		if !ok {
			break
		}
		if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], tk.JobID, tk.FencingToken); err != nil {
			t.Fatalf("complete drained task %s: %v", tk.Action, err)
		}
	}
	if _, err := store.GetBackup(ctx, project.ID, bk1.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected GetBackup(bk1) ErrNotFound after delete, got %v", err)
	}
	var bk1State string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.backups WHERE id = $1`, bk1.ID).Scan(&bk1State); err != nil || bk1State != "deleted" {
		t.Fatalf("expected bk1 DB state='deleted', got %q err=%v", bk1State, err)
	}

	// 5. Explicit DeleteBackup on volume backup.
	if _, err := store.DeleteBackup(ctx, actor, project.ID, volBackup.ID); err != nil {
		t.Fatal("DeleteBackup volBackup:", err)
	}
	delTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || delTask.Action != "backup_delete" {
		t.Fatalf("ClaimHostVMTask backup_delete = (%#v, %t, %v)", delTask, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], delTask.JobID, delTask.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask backup_delete:", err)
	}
	if _, err := store.GetBackup(ctx, project.ID, volBackup.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected GetBackup(volBackup) ErrNotFound after delete, got %v", err)
	}
	var volBkState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.backups WHERE id = $1`, volBackup.ID).Scan(&volBkState); err != nil || volBkState != "deleted" {
		t.Fatalf("expected volBackup DB state='deleted', got %q err=%v", volBkState, err)
	}

	// 6. CloneVM on stopped VM and running KVM VM (quiesce=true + IncludeVolumes=true).
	stoppedClone, err := store.CloneVM(ctx, actor, catalog.VMCloneSpec{
		ProjectID: project.ID, SourceVMID: stoppedVM.ID, Name: "vm-stopped-clone",
		NetworkID: netA.ID,
	})
	if err != nil {
		t.Fatal("CloneVM stopped:", err)
	}
	stopCloneTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || stopCloneTask.Action != "vm_clone" || stopCloneTask.VMID != stoppedClone.ID {
		t.Fatalf("ClaimHostVMTask stopped vm_clone = (%#v, %t, %v)", stopCloneTask, ok, err)
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], stopCloneTask.JobID, stopCloneTask.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask stopped vm_clone:", err)
	}

	runningClone, err := store.CloneVM(ctx, actor, catalog.VMCloneSpec{
		ProjectID: project.ID, SourceVMID: runningVM.ID, Name: "vm-running-clone",
		NetworkID: netA.ID, IncludeVolumes: true, Quiesce: true,
	})
	if err != nil {
		t.Fatal("CloneVM running with volumes:", err)
	}
	runCloneTask, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || runCloneTask.Action != "vm_clone" || runCloneTask.VMID != runningClone.ID || runCloneTask.Storage == nil {
		t.Fatalf("ClaimHostVMTask running vm_clone = (%#v, %t, %v)", runCloneTask, ok, err)
	}
	if !runCloneTask.Storage.Quiesce {
		t.Fatal("expected quiesce=true on running KVM vm_clone task")
	}
	if len(runCloneTask.Storage.Disks) != 2 || len(runCloneTask.Storage.TargetDisks) != 2 {
		t.Fatalf("expected 2 disks (root + data) in vm_clone task, got disks=%d targets=%d",
			len(runCloneTask.Storage.Disks), len(runCloneTask.Storage.TargetDisks))
	}
	// Verify raw job payload contains disks, target_disks, and quiesce.
	var jobReq []byte
	if err := pool.QueryRow(ctx, `SELECT request FROM latticeve.jobs WHERE id = $1`, runCloneTask.JobID).Scan(&jobReq); err != nil {
		t.Fatal("read vm_clone job request:", err)
	}
	var reqMap map[string]any
	if err := json.Unmarshal(jobReq, &reqMap); err != nil {
		t.Fatal("unmarshal vm_clone job request:", err)
	}
	if reqMap["quiesce"] != true {
		t.Fatalf("vm_clone job request quiesce = %#v, want true", reqMap["quiesce"])
	}
	if err := store.CompleteHostVMTask(ctx, hostA.ID, fpA[:], runCloneTask.JobID, runCloneTask.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask running vm_clone:", err)
	}

	var clonedVolCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.volumes WHERE project_id = $1 AND attached_vm_id = $2 AND state = 'attached'`, project.ID, runningClone.ID).Scan(&clonedVolCount); err != nil {
		t.Fatal(err)
	}
	if clonedVolCount != 1 {
		t.Fatalf("expected 1 cloned data volume attached to %s, got %d", runningClone.ID, clonedVolCount)
	}

	// 7. Regression check: newly queued job (attempts=0) with slightly future available_at
	// (simulating backward wall-clock skew) is immediately claimed, while a retry job
	// (attempts=1) with future available_at waits until available_at passes.
	skewJobID, _ := newUUID()
	skewKey, _ := newUUID()
	skewTaskJSON, _ := json.Marshal(catalog.HostStorageTask{
		Kind: "backup_delete", ProjectID: project.ID, BackupID: vmBackup.ID,
		BackupTargetID: nfsTarget.ID, BackupObjectKey: "projects/skew/test",
	})
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, host_id, max_attempts, attempts, available_at)
		VALUES ($1, $2, 'storage', $3, 'backup_delete', $4, $5::jsonb, $6, 5, 1, clock_timestamp() + interval '30 seconds')`,
		skewJobID, project.ID, vmBackup.ID, "skew-retry-"+skewKey, string(skewTaskJSON), hostA.ID); err != nil {
		t.Fatal("insert future retry job:", err)
	}
	if _, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute); err != nil || ok {
		t.Fatalf("expected future retry job (attempts=1) not to be claimed, got ok=%t err=%v", ok, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET attempts = 0 WHERE id = $1`, skewJobID); err != nil {
		t.Fatal("set skew job attempts=0:", err)
	}
	skewClaimed, ok, err := store.ClaimHostVMTask(ctx, hostA.ID, fpA[:], time.Minute)
	if err != nil || !ok || skewClaimed.JobID != skewJobID {
		t.Fatalf("expected newly queued job (attempts=0) to be claimed despite skewed available_at, got (%#v, %t, %v)", skewClaimed, ok, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'failed', lease_owner = NULL, lease_until = NULL WHERE id = $1`, skewJobID); err != nil {
		t.Fatal(err)
	}

	// 8. Durable API Idempotency-Key Reserve / Complete / Release / Reap.
	reqHash := sha256.Sum256([]byte(`{"name":"vol-idem"}`))
	if _, exists, err := store.ReserveAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1", reqHash[:], time.Minute); err != nil || exists {
		t.Fatalf("Reserve new key = (%t, %v), want (false, nil)", exists, err)
	}
	// In-flight duplicate.
	if rec, exists, err := store.ReserveAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1", reqHash[:], time.Minute); err != nil || !exists || rec.Completed {
		t.Fatalf("Reserve in-flight key = (%#v, %t, %v), want exists=true completed=false", rec, exists, err)
	}
	// Complete and replay.
	if err := store.CompleteAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1", 201, []byte(`{"id":"v1"}`)); err != nil {
		t.Fatal("CompleteAPIIdempotencyKey:", err)
	}
	if rec, exists, err := store.ReserveAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1", reqHash[:], time.Minute); err != nil || !exists || !rec.Completed || rec.StatusCode != 201 || string(rec.ResponseBody) != `{"id":"v1"}` {
		t.Fatalf("Reserve completed key = (%#v, %t, %v)", rec, exists, err)
	}
	// Release allows re-reservation.
	if err := store.ReleaseAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1"); err != nil {
		t.Fatal("ReleaseAPIIdempotencyKey:", err)
	}
	if _, exists, err := store.ReserveAPIIdempotencyKey(ctx, "POST:/volumes:u1", "idem-1", reqHash[:], time.Second); err != nil || exists {
		t.Fatalf("Reserve after release = (%t, %v), want (false, nil)", exists, err)
	}
	// ReapExpiredJobs deletes expired idempotency rows.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.api_idempotency_keys SET expires_at = clock_timestamp() - interval '1 second' WHERE idempotency_key = 'idem-1'`); err != nil {
		t.Fatal(err)
	}
	if err := store.ReapExpiredJobs(ctx); err != nil {
		t.Fatal("ReapExpiredJobs:", err)
	}
	var idemRemaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.api_idempotency_keys WHERE idempotency_key = 'idem-1'`).Scan(&idemRemaining); err != nil || idemRemaining != 0 {
		t.Fatalf("expected expired idempotency key reaped, remaining=%d err=%v", idemRemaining, err)
	}

	// 9. DetachVolume cleanly releases volumes whose parent VM is already deleted.
	orphanVol, err := store.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: project.ID, ZoneID: zoneA.ID, StoragePoolID: poolA.ID,
		Name: "vol-orphan-detach", SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatal("CreateVolume orphan:", err)
	}
	deletedVM := createAndBootVM("vm-deleted-orphan-parent", "bk-it-vm-orphan-parent", true)
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'deleted' WHERE id = $1`, deletedVM.ID); err != nil {
		t.Fatal("mark parent VM deleted:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.volumes SET state = 'attached', attached_vm_id = $2, device_name = 'vdc' WHERE id = $1`, orphanVol.ID, deletedVM.ID); err != nil {
		t.Fatal("attach orphan volume to deleted VM:", err)
	}
	detached, err := store.DetachVolume(ctx, project.ID, orphanVol.ID)
	if err != nil {
		t.Fatalf("DetachVolume on deleted parent VM: %v", err)
	}
	if detached.State != "available" || detached.AttachedVMID != "" || detached.DeviceName != "" {
		t.Fatalf("detached orphan volume = %#v, want available and cleared", detached)
	}
}
