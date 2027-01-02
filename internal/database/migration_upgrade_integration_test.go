package database

import (
	"context"
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/catalog"
)

// TestIncrementalMigrationUpgradesPostgres verifies that upgrading live data
// across baseline schema versions preserves existing rows, applies backfills,
// and updates constraints cleanly to the latest schemaVersion.
func TestIncrementalMigrationUpgradesPostgres(t *testing.T) {
	dsn := os.Getenv("LATTICEVE_TEST_UPGRADE_DATABASE_URL")
	if dsn == "" {
		t.Skip("LATTICEVE_TEST_UPGRADE_DATABASE_URL not set")
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "upgrade-integration-test-secret-key")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	var db string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil || db != "latticeve_upgrade_disposable_test" {
		t.Fatalf("dedicated latticeve_upgrade_disposable_test database required (got %q): %v", db, err)
	}

	resetSchema := func(t *testing.T) {
		t.Helper()
		if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS latticeve CASCADE"); err != nil {
			t.Fatalf("drop schema: %v", err)
		}
	}

	mustExec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("exec %q: %v", query, err)
		}
	}

	assertLatestSchema := func(t *testing.T) {
		t.Helper()
		if err := Migrate(ctx, pool); err != nil {
			t.Fatalf("Migrate to latest: %v", err)
		}
		if err := Ready(ctx, pool); err != nil {
			t.Fatalf("Ready after upgrade: %v", err)
		}
		var ver int
		if err := pool.QueryRow(ctx, "SELECT version FROM latticeve.schema_version WHERE singleton = true").Scan(&ver); err != nil || ver != schemaVersion {
			t.Fatalf("schema version = %d, want %d: %v", ver, schemaVersion, err)
		}
	}

	// Verify jobs_action_check accepts backup and vm_clone actions inside a
	// rolled-back transaction.
	assertJobActionsAllowed := func(t *testing.T, projectID, resourceID string) {
		t.Helper()
		for _, action := range []string{"backup_create", "backup_restore", "backup_delete", "vm_clone"} {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin tx for action %s: %v", action, err)
			}
			id, err := newUUID()
			if err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			_, execErr := tx.Exec(ctx, `INSERT INTO latticeve.jobs
				(id, project_id, resource_type, resource_id, action, idempotency_key)
				VALUES ($1, $2, 'vm', $3, $4, $5)`,
				id, projectID, resourceID, action, "upgrade-check-"+action+"-"+id)
			_ = tx.Rollback(ctx)
			if execErr != nil {
				t.Fatalf("jobs_action_check rejected %q: %v", action, execErr)
			}
		}
	}

	t.Run("v49_to_latest", func(t *testing.T) {
		resetSchema(t)
		if err := migrateTo(ctx, pool, 49); err != nil {
			t.Fatalf("migrateTo(49): %v", err)
		}

		zoneID, _ := newUUID()
		accountID, _ := newUUID()
		projectID, _ := newUUID()
		netOfferingID, _ := newUUID()
		networkID, _ := newUUID()
		hostID, _ := newUUID()
		vmOfferingID, _ := newUUID()
		templateID, _ := newUUID()
		vmID, _ := newUUID()
		portID, _ := newUUID()
		volID, _ := newUUID()
		jobID, _ := newUUID()
		sgID, _ := newUUID()

		mustExec(t, `INSERT INTO latticeve.zones (id, name, state) VALUES ($1, 'zone-v49', 'enabled')`, zoneID)
		mustExec(t, `INSERT INTO latticeve.accounts (id, name, state) VALUES ($1, 'acct-v49', 'enabled')`, accountID)
		mustExec(t, `INSERT INTO latticeve.projects (id, account_id, name, state) VALUES ($1, $2, 'proj-v49', 'enabled')`, projectID, accountID)
		mustExec(t, `INSERT INTO latticeve.network_offerings (id, name, topology) VALUES ($1, 'netoff-v49', 'routed')`, netOfferingID)
		mustExec(t, `INSERT INTO latticeve.networks (id, project_id, zone_id, offering_id, name, ipv4_cidr, ipv4_gateway, state)
			VALUES ($1, $2, $3, $4, 'net-v49', '10.49.0.0/24', '10.49.0.1', 'ready')`,
			networkID, projectID, zoneID, netOfferingID)
		mustExec(t, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, state, cpus, memory_bytes, last_heartbeat_at)
			VALUES ($1, $2, 'host-v49', '10.49.1.10', 'enabled', 16, $3, now())`, hostID, zoneID, int64(32<<30))
		mustExec(t, `INSERT INTO latticeve.vm_offerings (id, name, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, 'off-v49', 2, $2, $3)`, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.templates (id, name, image_ref, os_type, minimum_cpus, minimum_memory_bytes, state)
			VALUES ($1, 'tpl-v49', 'https://example.invalid/tpl.qcow2', 'linux', 1, $2, 'ready')`, templateID, int64(1<<30))
		mustExec(t, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, state, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, $2, 'vm-v49', $3, $4, 'stopped', 2, $5, $6)`, vmID, projectID, templateID, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.security_groups (id, project_id, name, description)
			VALUES ($1, $2, 'user-sg-v49', 'pre-existing sg')`, sgID, projectID)
		mustExec(t, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, host_id, state)
			VALUES ($1, $2, $3, 'vm', $4, '02:49:00:00:00:01', $5, 'ready')`, portID, projectID, networkID, vmID, hostID)
		mustExec(t, `INSERT INTO latticeve.volumes (id, project_id, zone_id, name, size_bytes, format, state, attached_vm_id, device_name)
			VALUES ($1, $2, $3, 'vol-v49', $4, 'raw', 'attached', $5, 'vdb')`, volID, projectID, zoneID, int64(1<<30), vmID)
		mustExec(t, `INSERT INTO latticeve.jobs (id, project_id, resource_type, resource_id, action, idempotency_key, request, status)
			VALUES ($1, $2, 'vm', $3, 'create', 'v49-create-1', $4::jsonb, 'succeeded')`,
			jobID, projectID, vmID, `{"network_id":"`+networkID+`"}`)

		assertLatestSchema(t)

		// Existing rows survived.
		var vmName, tplArch string
		if err := pool.QueryRow(ctx, `SELECT vm.name, t.architecture
			FROM latticeve.virtual_machines vm
			JOIN latticeve.templates t ON t.id = vm.template_id
			WHERE vm.id = $1`, vmID).Scan(&vmName, &tplArch); err != nil {
			t.Fatalf("read upgraded VM/template: %v", err)
		}
		if vmName != "vm-v49" || tplArch != "amd64" {
			t.Fatalf("got vm=%q arch=%q, want vm-v49/amd64", vmName, tplArch)
		}

		// Default SG created and managed egress rules backfilled onto ungrouped port (v55/v56).
		var managedRuleCount int
		if err := pool.QueryRow(ctx, `SELECT count(*)
			FROM latticeve.port_security_groups psg
			JOIN latticeve.security_groups sg ON sg.id = psg.security_group_id
			JOIN latticeve.security_group_rules r ON r.security_group_id = sg.id
			WHERE psg.port_id = $1 AND sg.name = 'default' AND r.managed = true`, portID).Scan(&managedRuleCount); err != nil {
			t.Fatalf("check backfilled default SG rules: %v", err)
		}
		if managedRuleCount < 2 {
			t.Fatalf("managed default SG rule count = %d, want >= 2", managedRuleCount)
		}

		// nic_index populated by v61.
		var nicIndex int
		if err := pool.QueryRow(ctx, `SELECT nic_index FROM latticeve.network_ports WHERE id = $1`, portID).Scan(&nicIndex); err != nil {
			t.Fatalf("read nic_index: %v", err)
		}
		if nicIndex != 0 {
			t.Fatalf("nic_index = %d, want 0", nicIndex)
		}

		// Volume and user SG preserved.
		var volName string
		if err := pool.QueryRow(ctx, `SELECT name FROM latticeve.volumes WHERE id = $1`, volID).Scan(&volName); err != nil || volName != "vol-v49" {
			t.Fatalf("volume after upgrade = %q, err=%v", volName, err)
		}
		var sgName string
		if err := pool.QueryRow(ctx, `SELECT name FROM latticeve.security_groups WHERE id = $1`, sgID).Scan(&sgName); err != nil || sgName != "user-sg-v49" {
			t.Fatalf("user SG after upgrade = %q, err=%v", sgName, err)
		}

		assertJobActionsAllowed(t, projectID, vmID)
	})

	t.Run("v60_to_latest", func(t *testing.T) {
		resetSchema(t)
		if err := migrateTo(ctx, pool, 60); err != nil {
			t.Fatalf("migrateTo(60): %v", err)
		}

		zoneID, _ := newUUID()
		accountID, _ := newUUID()
		projectID, _ := newUUID()
		netOfferingID, _ := newUUID()
		networkID, _ := newUUID()
		hostID, _ := newUUID()
		vmOfferingID, _ := newUUID()
		templateID, _ := newUUID()
		vmID, _ := newUUID()
		clusterID, _ := newUUID()
		joinHash := sha256.Sum256([]byte("v60-join-token"))

		mustExec(t, `INSERT INTO latticeve.zones (id, name, state) VALUES ($1, 'zone-v60', 'enabled')`, zoneID)
		mustExec(t, `INSERT INTO latticeve.accounts (id, name, state) VALUES ($1, 'acct-v60', 'enabled')`, accountID)
		mustExec(t, `INSERT INTO latticeve.projects (id, account_id, name, state) VALUES ($1, $2, 'proj-v60', 'enabled')`, projectID, accountID)
		mustExec(t, `INSERT INTO latticeve.network_offerings (id, name, topology) VALUES ($1, 'netoff-v60', 'routed')`, netOfferingID)
		mustExec(t, `INSERT INTO latticeve.networks (id, project_id, zone_id, offering_id, name, ipv4_cidr, ipv4_gateway, state)
			VALUES ($1, $2, $3, $4, 'net-v60', '10.60.0.0/24', '10.60.0.1', 'ready')`,
			networkID, projectID, zoneID, netOfferingID)
		mustExec(t, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, state, cpus, memory_bytes, last_heartbeat_at)
			VALUES ($1, $2, 'host-v60', '10.60.1.10', 'enabled', 16, $3, now())`, hostID, zoneID, int64(32<<30))
		mustExec(t, `INSERT INTO latticeve.vm_offerings (id, name, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, 'off-v60', 2, $2, $3)`, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.templates (id, name, image_ref, os_type, minimum_cpus, minimum_memory_bytes, state, firmware, tpm_enabled)
			VALUES ($1, 'tpl-v60', 'https://example.invalid/tpl.qcow2', 'linux', 1, $2, 'ready', 'uefi', false)`, templateID, int64(1<<30))
		mustExec(t, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, state, cpus, memory_bytes, root_disk_bytes, firmware, tpm_enabled)
			VALUES ($1, $2, 'vm-v60', $3, $4, 'running', 2, $5, $6, 'uefi', false)`, vmID, projectID, templateID, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.k3s_clusters (id, project_id, network_id, name, k3s_version, template_id, control_plane_offering_id, worker_offering_id, join_token_hash, state)
			VALUES ($1, $2, $3, 'k3s-v60', 'v1.31.1+k3s1', $4, $5, $5, $6, 'ready')`,
			clusterID, projectID, networkID, templateID, vmOfferingID, joinHash[:])

		assertLatestSchema(t)

		// K3s cluster preserved and new tables exist.
		var clName string
		if err := pool.QueryRow(ctx, `SELECT name FROM latticeve.k3s_clusters WHERE id = $1`, clusterID).Scan(&clName); err != nil || clName != "k3s-v60" {
			t.Fatalf("k3s cluster after upgrade = %q, err=%v", clName, err)
		}
		for _, table := range []string{"k3s_node_pools", "backup_targets", "backup_policies", "backups"} {
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass('latticeve.' || $1) IS NOT NULL`, table).Scan(&exists); err != nil || !exists {
				t.Fatalf("expected table latticeve.%s after upgrade (exists=%t, err=%v)", table, exists, err)
			}
		}
		assertJobActionsAllowed(t, projectID, vmID)
	})

	t.Run("v64_to_latest", func(t *testing.T) {
		resetSchema(t)
		if err := migrateTo(ctx, pool, 64); err != nil {
			t.Fatalf("migrateTo(64): %v", err)
		}

		zoneID, _ := newUUID()
		accountID, _ := newUUID()
		projectID, _ := newUUID()
		hostID, _ := newUUID()
		vmOfferingID, _ := newUUID()
		templateID, _ := newUUID()
		vmID, _ := newUUID()
		volID, _ := newUUID()

		mustExec(t, `INSERT INTO latticeve.zones (id, name, state) VALUES ($1, 'zone-v64', 'enabled')`, zoneID)
		mustExec(t, `INSERT INTO latticeve.accounts (id, name, state) VALUES ($1, 'acct-v64', 'enabled')`, accountID)
		mustExec(t, `INSERT INTO latticeve.projects (id, account_id, name, state) VALUES ($1, $2, 'proj-v64', 'enabled')`, projectID, accountID)
		mustExec(t, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, state, cpus, memory_bytes, last_heartbeat_at)
			VALUES ($1, $2, 'host-v64', '10.64.1.10', 'enabled', 16, $3, now())`, hostID, zoneID, int64(32<<30))
		mustExec(t, `INSERT INTO latticeve.vm_offerings (id, name, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, 'off-v64', 2, $2, $3)`, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.templates (id, name, image_ref, os_type, minimum_cpus, minimum_memory_bytes, state)
			VALUES ($1, 'tpl-v64', 'https://example.invalid/tpl.qcow2', 'linux', 1, $2, 'ready')`, templateID, int64(1<<30))
		mustExec(t, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, state, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, $2, 'vm-v64', $3, $4, 'stopped', 2, $5, $6)`, vmID, projectID, templateID, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.volumes (id, project_id, zone_id, name, size_bytes, format, state)
			VALUES ($1, $2, $3, 'vol-v64', $4, 'qcow2', 'available')`, volID, projectID, zoneID, int64(2<<30))

		assertLatestSchema(t)

		// Verify rows survived and backup/clone APIs work cleanly.
		var vmName, volState string
		if err := pool.QueryRow(ctx, `SELECT vm.name, v.state
			FROM latticeve.virtual_machines vm
			JOIN latticeve.volumes v ON v.project_id = vm.project_id
			WHERE vm.id = $1 AND v.id = $2`, vmID, volID).Scan(&vmName, &volState); err != nil {
			t.Fatalf("read upgraded v64 rows: %v", err)
		}
		if vmName != "vm-v64" || volState != "available" {
			t.Fatalf("got vm=%q volState=%q, want vm-v64/available", vmName, volState)
		}
		if !catalog.ValidUUID(vmID) {
			t.Fatal("invalid vmID")
		}
		assertJobActionsAllowed(t, projectID, vmID)
	})

	t.Run("v67_to_latest", func(t *testing.T) {
		resetSchema(t)
		if err := migrateTo(ctx, pool, 67); err != nil {
			t.Fatalf("migrateTo(67): %v", err)
		}

		zoneID, _ := newUUID()
		accountID, _ := newUUID()
		projectID, _ := newUUID()
		hostID, _ := newUUID()
		vmOfferingID, _ := newUUID()
		templateID, _ := newUUID()
		vmID, _ := newUUID()
		targetID, _ := newUUID()
		policyID, _ := newUUID()
		backupID, _ := newUUID()

		mustExec(t, `INSERT INTO latticeve.zones (id, name, state) VALUES ($1, 'zone-v67', 'enabled')`, zoneID)
		mustExec(t, `INSERT INTO latticeve.accounts (id, name, state) VALUES ($1, 'acct-v67', 'enabled')`, accountID)
		mustExec(t, `INSERT INTO latticeve.projects (id, account_id, name, state) VALUES ($1, $2, 'proj-v67', 'enabled')`, projectID, accountID)
		mustExec(t, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, state, cpus, memory_bytes, last_heartbeat_at)
			VALUES ($1, $2, 'host-v67', '10.67.1.10', 'enabled', 16, $3, now())`, hostID, zoneID, int64(32<<30))
		mustExec(t, `INSERT INTO latticeve.vm_offerings (id, name, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, 'off-v67', 2, $2, $3)`, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.templates (id, name, image_ref, os_type, minimum_cpus, minimum_memory_bytes, state)
			VALUES ($1, 'tpl-v67', 'https://example.invalid/tpl.qcow2', 'linux', 1, $2, 'ready')`, templateID, int64(1<<30))
		mustExec(t, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, state, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, $2, 'vm-v67', $3, $4, 'stopped', 2, $5, $6)`, vmID, projectID, templateID, vmOfferingID, int64(2<<30), int64(20<<30))
		mustExec(t, `INSERT INTO latticeve.backup_targets (id, name, kind, enabled, is_default, nfs_server, nfs_export_path, nfs_local_path)
			VALUES ($1, 'nfs-v67', 'nfs', true, true, '10.67.0.5', '/export/backups', '/var/lib/latticeve/backups')`, targetID)
		mustExec(t, `INSERT INTO latticeve.backup_policies (id, project_id, name, source_type, source_id, backup_target_id, interval_minutes)
			VALUES ($1, $2, 'pol-v67', 'vm', $3, $4, 60)`, policyID, projectID, vmID, targetID)
		mustExec(t, `INSERT INTO latticeve.backups (id, project_id, policy_id, backup_target_id, source_type, source_id, source_name, name, object_key, state)
			VALUES ($1, $2, $3, $4, 'vm', $5, 'vm-v67', 'bak-v67', 'vm/vm-v67/bak-1', 'ready')`, backupID, projectID, policyID, targetID, vmID)

		assertLatestSchema(t)

		var nfsLocalPath, policyName, backupState, vmName string
		if err := pool.QueryRow(ctx, `SELECT bt.nfs_local_path, bp.name, b.state, vm.name
			FROM latticeve.backup_targets bt
			JOIN latticeve.backup_policies bp ON bp.backup_target_id = bt.id
			JOIN latticeve.backups b ON b.policy_id = bp.id
			JOIN latticeve.virtual_machines vm ON vm.id = b.source_id
			WHERE bt.id = $1 AND bp.id = $2 AND b.id = $3 AND vm.id = $4`,
			targetID, policyID, backupID, vmID).Scan(&nfsLocalPath, &policyName, &backupState, &vmName); err != nil {
			t.Fatalf("read upgraded v67 rows: %v", err)
		}
		if nfsLocalPath != "/var/lib/latticeve/backups" || policyName != "pol-v67" || backupState != "ready" || vmName != "vm-v67" {
			t.Fatalf("unexpected upgraded v67 rows: nfs=%q policy=%q backup=%q vm=%q", nfsLocalPath, policyName, backupState, vmName)
		}

		var hasIdempotencyTable bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('latticeve.api_idempotency_keys') IS NOT NULL`).Scan(&hasIdempotencyTable); err != nil || !hasIdempotencyTable {
			t.Fatalf("expected table latticeve.api_idempotency_keys after upgrade (exists=%t, err=%v)", hasIdempotencyTable, err)
		}

		cat := NewCatalog(pool)
		reqHash := sha256.Sum256([]byte(`{"upgrade":"v67"}`))
		if _, exists, err := cat.ReserveAPIIdempotencyKey(ctx, "POST:/upgrade-test", "idem-v67-1", reqHash[:], time.Hour); err != nil || exists {
			t.Fatalf("ReserveAPIIdempotencyKey after upgrade = (exists=%t, err=%v), want (false, nil)", exists, err)
		}
		if err := cat.CompleteAPIIdempotencyKey(ctx, "POST:/upgrade-test", "idem-v67-1", 202, []byte(`{"ok":true}`)); err != nil {
			t.Fatalf("CompleteAPIIdempotencyKey after upgrade: %v", err)
		}
		rec, exists, err := cat.ReserveAPIIdempotencyKey(ctx, "POST:/upgrade-test", "idem-v67-1", reqHash[:], time.Hour)
		if err != nil || !exists || !rec.Completed || rec.StatusCode != 202 || string(rec.ResponseBody) != `{"ok":true}` {
			t.Fatalf("idempotency round-trip after upgrade = (exists=%t, rec=%+v, err=%v)", exists, rec, err)
		}

		assertJobActionsAllowed(t, projectID, vmID)
	})
}
