package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
)

func scanVMMigration(row interface{ Scan(...any) error }) (catalog.VMMigration, error) {
	var m catalog.VMMigration
	err := row.Scan(&m.ID, &m.ProjectID, &m.VMID, &m.SourceHostID, &m.TargetHostID,
		&m.Mode, &m.State, &m.Error, &m.CreatedAt, &m.CompletedAt)
	return m, err
}

func (c *Catalog) ListVMMigrations(ctx context.Context, projectID, vmID string) ([]catalog.VMMigration, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, vm_id::text, source_host_id::text, target_host_id::text,
			mode, state, error, created_at, completed_at
		FROM latticeve.vm_migrations
		WHERE project_id = $1 AND vm_id = $2
		ORDER BY created_at DESC, id`, projectID, vmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.VMMigration, 0)
	for rows.Next() {
		item, err := scanVMMigration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) MigrateVM(ctx context.Context, actor catalog.Principal, spec catalog.VMMigrateSpec) (catalog.VM, catalog.VMMigration, error) {
	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	if mode == "" {
		mode = "auto"
	}
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VMID) || !catalog.ValidUUID(spec.TargetHostID) ||
		(mode != "auto" && mode != "cold" && mode != "live") {
		return catalog.VM{}, catalog.VMMigration{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, spec.ProjectID); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}

	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines
		WHERE project_id = $1 AND id = $2 FOR UPDATE`, spec.ProjectID, spec.VMID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: VM not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if vm.State == "deleting" || vm.State == "deleted" || vm.State == "queued" || vm.State == "provisioning" || vm.State == "migrating" {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: cannot migrate VM while in state %q", catalog.ErrInvalidState, vm.State)
	}
	if !catalog.ValidUUID(vm.HostID) || !catalog.ValidUUID(vm.StoragePoolID) {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: VM must be placed on a host and storage pool before migrating", catalog.ErrConflict)
	}
	if vm.HostID == spec.TargetHostID {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host is already the VM's current host", catalog.ErrConflict)
	}

	active, err := vmHasActiveJob(ctx, tx, spec.ProjectID, spec.VMID)
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if active {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}

	effectiveMode := mode
	if mode == "auto" {
		switch {
		case vm.State == "stopped":
			effectiveMode = "cold"
		case vm.State == "running" && vm.Runtime == "libvirt":
			effectiveMode = "live"
		case vm.State == "running" && vm.Runtime == "firecracker":
			return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: live migration is not supported for Firecracker VMs; stop the VM for cold migration", catalog.ErrUnsupportedFeature)
		default:
			return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: cannot migrate VM while in state %q", catalog.ErrInvalidState, vm.State)
		}
	} else if effectiveMode == "cold" {
		if vm.State != "stopped" {
			return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: cold migration requires VM to be stopped (current state: %q)", catalog.ErrInvalidState, vm.State)
		}
	} else if effectiveMode == "live" {
		if vm.Runtime != "libvirt" {
			return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: live migration is only supported for KVM (libvirt) VMs, not %q", catalog.ErrUnsupportedFeature, vm.Runtime)
		}
		if vm.State != "running" {
			return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: live migration requires VM to be running (current state: %q)", catalog.ErrInvalidState, vm.State)
		}
	}

	var srcZoneID, srcArch string
	if err := tx.QueryRow(ctx, `SELECT zone_id::text, architecture FROM latticeve.hosts WHERE id = $1`, vm.HostID).
		Scan(&srcZoneID, &srcArch); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}

	var dstZoneID, dstState, dstArch, dstAddr string
	var dstHeartbeat bool
	err = tx.QueryRow(ctx, `SELECT zone_id::text, state, architecture, host(management_address), last_heartbeat_at IS NOT NULL
		FROM latticeve.hosts WHERE id = $1 FOR SHARE`, spec.TargetHostID).
		Scan(&dstZoneID, &dstState, &dstArch, &dstAddr, &dstHeartbeat)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if dstZoneID != srcZoneID {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host must be in the same zone as the source host", catalog.ErrConflict)
	}
	if dstState != "enabled" {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host is in state %q and must be enabled", catalog.ErrConflict, dstState)
	}
	if !dstHeartbeat {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host has not reported a heartbeat yet", catalog.ErrConflict)
	}
	if dstArch != srcArch {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host architecture %q does not match source host architecture %q", catalog.ErrConflict, dstArch, srcArch)
	}

	// Verify shared storage: target host must mount the VM's root pool and every attached data volume pool.
	var rootMounted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.host_storage_pools
		WHERE host_id = $1 AND storage_pool_id = $2 AND state = 'enabled'
	)`, spec.TargetHostID, vm.StoragePoolID).Scan(&rootMounted); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if !rootMounted {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host does not mount the VM's root storage pool", catalog.ErrConflict)
	}
	var unmountedVolumes int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.volumes v
		WHERE v.attached_vm_id = $1 AND v.state = 'attached'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.host_storage_pools hsp
				WHERE hsp.host_id = $2 AND hsp.storage_pool_id = COALESCE(v.storage_pool_id, $3::uuid) AND hsp.state = 'enabled'
			)`, vm.ID, spec.TargetHostID, vm.StoragePoolID).Scan(&unmountedVolumes); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if unmountedVolumes > 0 {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host does not mount the storage pool for %d attached data volume(s)", catalog.ErrConflict, unmountedVolumes)
	}

	// Enforce affinity / anti-affinity constraints on target host.
	var affinityViolation bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.affinity_group_members agm
		JOIN latticeve.affinity_groups ag ON ag.id = agm.affinity_group_id
		JOIN latticeve.affinity_group_members peer ON peer.affinity_group_id = ag.id AND peer.vm_id <> agm.vm_id
		JOIN latticeve.virtual_machines pvm ON pvm.id = peer.vm_id AND pvm.state <> 'deleted'
		WHERE agm.vm_id = $1 AND (
			(ag.type = 'host_anti_affinity' AND pvm.host_id = $2)
			OR (ag.type = 'host_affinity' AND pvm.host_id IS NOT NULL AND pvm.host_id <> $2)
		)
	)`, vm.ID, spec.TargetHostID).Scan(&affinityViolation); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if affinityViolation {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: target host violates VM affinity or anti-affinity group rules", catalog.ErrConflict)
	}
	var attachedPCICount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.host_pci_devices WHERE attached_vm_id = $1::uuid`, vm.ID).Scan(&attachedPCICount); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if attachedPCICount > 0 {
		return catalog.VM{}, catalog.VMMigration{}, fmt.Errorf("%w: detach all PCI/GPU passthrough devices before migrating this VM", catalog.ErrConflict)
	}

	migID, err := newUUID()
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}

	if effectiveMode == "cold" {
		// Note: vm_root_disk_intents.host_id is intentionally preserved because owner.json
		// on the shared storage pool records the original DiskHostID.
		updatedVM, err := scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
			SET host_id = $3, updated_at = now()
			WHERE id = $1 AND project_id = $2
			RETURNING `+vmColumns, vm.ID, spec.ProjectID, spec.TargetHostID))
		if err != nil {
			return catalog.VM{}, catalog.VMMigration{}, err
		}
		if err := relocateVMOwnedResourcesTx(ctx, tx, spec.ProjectID, vm.ID, spec.TargetHostID); err != nil {
			return catalog.VM{}, catalog.VMMigration{}, err
		}
		mig, err := scanVMMigration(tx.QueryRow(ctx, `INSERT INTO latticeve.vm_migrations
			(id, project_id, vm_id, source_host_id, target_host_id, mode, state, completed_at)
			VALUES ($1, $2, $3, $4, $5, 'cold', 'completed', clock_timestamp())
			RETURNING id::text, project_id::text, vm_id::text, source_host_id::text, target_host_id::text, mode, state, error, created_at, completed_at`,
			migID, spec.ProjectID, vm.ID, vm.HostID, spec.TargetHostID))
		if err != nil {
			return catalog.VM{}, catalog.VMMigration{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.VM{}, catalog.VMMigration{}, err
		}
		return updatedVM, mig, nil
	}

	// Live migration (running libvirt VM).
	updatedVM, err := scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
		SET state = 'migrating', desired_generation = desired_generation + 1, updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING `+vmColumns, vm.ID, spec.ProjectID))
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	mig, err := scanVMMigration(tx.QueryRow(ctx, `INSERT INTO latticeve.vm_migrations
		(id, project_id, vm_id, source_host_id, target_host_id, mode, state)
		VALUES ($1, $2, $3, $4, $5, 'live', 'migrating')
		RETURNING id::text, project_id::text, vm_id::text, source_host_id::text, target_host_id::text, mode, state, error, created_at, completed_at`,
		migID, spec.ProjectID, vm.ID, vm.HostID, spec.TargetHostID))
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	reqJSON, err := json.Marshal(struct {
		MigrationID         string `json:"migration_id"`
		TargetHostID        string `json:"target_host_id"`
		TargetHostAddress   string `json:"target_host_address"`
		Live                bool   `json:"live"`
	}{
		MigrationID:       migID,
		TargetHostID:      spec.TargetHostID,
		TargetHostAddress: dstAddr,
		Live:              true,
	})
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      spec.ProjectID,
		ResourceID:     vm.ID,
		Action:         "migrate",
		IdempotencyKey: "migrate-" + migID + "-" + time.Now().UTC().Format("20060102150405"),
		Request:        reqJSON,
	})
	if err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation = $2 WHERE id = $1`, job.ID, updatedVM.DesiredGeneration); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, catalog.VMMigration{}, err
	}
	c.notifyTaskQueued(vm.HostID)
	return updatedVM, mig, nil
}

func relocateVMOwnedResourcesTx(ctx context.Context, tx pgx.Tx, projectID, vmID, targetHostID string) error {
	if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET host_id = $3, updated_at = now()
		WHERE project_id = $2 AND state <> 'deleting' AND (
			(owner_type = 'vm' AND owner_id = $1)
			OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
		)`, vmID, projectID, targetHostID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET host_id = $3
		WHERE project_id = $2 AND vm_id = $1 AND state <> 'deleted'`, vmID, projectID, targetHostID); err != nil {
		return err
	}
	return nil
}
