package database

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
)

type RootDiskIntent struct {
	ID, VMID, HostID, StoragePoolID string
	SizeBytes                       int64
	VMGeneration                    int64
}

// PrepareRootDisk records a stable disk identity before any host I/O. It is
// not a launch authorization or proof that storage is reachable from the host.
func (c *Catalog) PrepareRootDisk(ctx context.Context, jobID, worker string, fence int64, hostID, poolID string) (RootDiskIntent, error) {
	if !validUUIDString(jobID) || !validUUIDString(hostID) || !validUUIDString(poolID) || strings.TrimSpace(worker) == "" || fence <= 0 {
		return RootDiskIntent{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return RootDiskIntent{}, err
	}
	defer tx.Rollback(context.Background())

	var intent RootDiskIntent
	var projectID string
	err = tx.QueryRow(ctx, `SELECT project_id::text, resource_id::text, vm_generation FROM latticeve.jobs
		WHERE id=$1 AND lease_owner=$2 AND fencing_token=$3 AND lease_until>clock_timestamp()
			AND status='running' AND action='create' AND vm_generation IS NOT NULL FOR UPDATE`, jobID, worker, fence).
		Scan(&projectID, &intent.VMID, &intent.VMGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return RootDiskIntent{}, jobs.ErrStaleLease
	}
	if err != nil {
		return RootDiskIntent{}, err
	}
	err = tx.QueryRow(ctx, `SELECT root_disk_bytes FROM latticeve.virtual_machines
		WHERE id=$1 AND project_id=$2 AND desired_generation=$3 AND state='queued' FOR UPDATE`,
		intent.VMID, projectID, intent.VMGeneration).Scan(&intent.SizeBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return RootDiskIntent{}, catalog.ErrInvalidState
	}
	if err != nil {
		return RootDiskIntent{}, err
	}
	var existingJob string
	var existingGeneration, existingSize int64
	err = tx.QueryRow(ctx, `SELECT id::text, host_id::text, storage_pool_id::text, create_job_id::text, vm_generation, size_bytes
		FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, intent.VMID).
		Scan(&intent.ID, &intent.HostID, &intent.StoragePoolID, &existingJob, &existingGeneration, &existingSize)
	switch {
	case err == nil:
		if !strings.EqualFold(existingJob, jobID) || existingGeneration != intent.VMGeneration || existingSize != intent.SizeBytes ||
			!strings.EqualFold(intent.HostID, hostID) || !strings.EqualFold(intent.StoragePoolID, poolID) {
			return RootDiskIntent{}, catalog.ErrConflict
		}
	case errors.Is(err, pgx.ErrNoRows):
		intent.ID, err = newUUID()
		if err != nil {
			return RootDiskIntent{}, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO latticeve.vm_root_disk_intents
			(id,vm_id,create_job_id,vm_generation,host_id,storage_pool_id,size_bytes)
			SELECT $1,$2,$3,$4,h.id,p.id,$7 FROM latticeve.hosts h
			JOIN latticeve.storage_pools p ON p.zone_id=h.zone_id
			JOIN latticeve.zones z ON z.id=h.zone_id
			WHERE h.id=$5 AND p.id=$6 AND h.state='enabled' AND h.last_heartbeat_at IS NOT NULL
				AND p.state='enabled' AND z.state='enabled'
			FOR SHARE OF h,p,z
			RETURNING host_id::text, storage_pool_id::text`,
			intent.ID, intent.VMID, jobID, intent.VMGeneration, hostID, poolID, intent.SizeBytes).
			Scan(&intent.HostID, &intent.StoragePoolID)
		if errors.Is(err, pgx.ErrNoRows) {
			return RootDiskIntent{}, catalog.ErrInvalidState
		}
		if err != nil {
			return RootDiskIntent{}, err
		}
	default:
		return RootDiskIntent{}, err
	}
	var leaseActive bool
	if err := tx.QueryRow(ctx, `SELECT lease_until>clock_timestamp() FROM latticeve.jobs WHERE id=$1`, jobID).Scan(&leaseActive); err != nil {
		return RootDiskIntent{}, err
	}
	if !leaseActive {
		return RootDiskIntent{}, jobs.ErrStaleLease
	}
	if err := tx.Commit(ctx); err != nil {
		return RootDiskIntent{}, err
	}
	return intent, nil
}
