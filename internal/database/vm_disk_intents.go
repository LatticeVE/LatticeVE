package database

import (
	"context"
	"crypto/sha256"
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
	TemplateID                      string
	RawSizeBytes                    int64
	RawSHA256                       [sha256.Size]byte
}

// PrepareRootDisk records a stable disk identity before any host I/O. It is
// not a launch authorization or proof that storage is reachable from the host.
func (c *Catalog) PrepareRootDisk(ctx context.Context, jobID, worker string, fence int64, hostID, poolID string) (RootDiskIntent, error) {
	if !catalog.ValidUUID(jobID) || !catalog.ValidUUID(hostID) || !catalog.ValidUUID(poolID) || strings.TrimSpace(worker) == "" || fence <= 0 {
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
	err = tx.QueryRow(ctx, `SELECT root_disk_bytes, coalesce(template_id::text, '') FROM latticeve.virtual_machines
		WHERE id=$1 AND project_id=$2 AND desired_generation=$3 AND state='queued' FOR UPDATE`,
		intent.VMID, projectID, intent.VMGeneration).Scan(&intent.SizeBytes, &intent.TemplateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RootDiskIntent{}, catalog.ErrInvalidState
	}
	if err != nil {
		return RootDiskIntent{}, err
	}
	var existingJob string
	var existingTemplate string
	var digest []byte
	var existingGeneration, existingSize int64
	err = tx.QueryRow(ctx, `SELECT id::text, host_id::text, storage_pool_id::text, create_job_id::text, vm_generation, size_bytes,
			coalesce(template_id::text,''), coalesce(raw_size_bytes,0), raw_sha256
		FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, intent.VMID).
		Scan(&intent.ID, &intent.HostID, &intent.StoragePoolID, &existingJob, &existingGeneration, &existingSize,
			&existingTemplate, &intent.RawSizeBytes, &digest)
	switch {
	case err == nil:
		if !strings.EqualFold(existingJob, jobID) || existingGeneration != intent.VMGeneration || existingSize != intent.SizeBytes ||
			!strings.EqualFold(existingTemplate, intent.TemplateID) || !strings.EqualFold(intent.HostID, hostID) || !strings.EqualFold(intent.StoragePoolID, poolID) {
			return RootDiskIntent{}, catalog.ErrConflict
		}
	case errors.Is(err, pgx.ErrNoRows):
		if intent.TemplateID != "" {
			err = tx.QueryRow(ctx, `SELECT raw_size_bytes,raw_sha256 FROM latticeve.templates
				WHERE id=$1 AND state='ready' AND raw_size_bytes IS NOT NULL AND raw_size_bytes<=$2 AND $2::bigint % 512 = 0
				FOR SHARE`, intent.TemplateID, intent.SizeBytes).Scan(&intent.RawSizeBytes, &digest)
			if errors.Is(err, pgx.ErrNoRows) {
				return RootDiskIntent{}, catalog.ErrOfferingUnavailable
			}
			if err != nil {
				return RootDiskIntent{}, err
			}
		} else if intent.SizeBytes <= 0 || intent.SizeBytes%512 != 0 {
			return RootDiskIntent{}, catalog.ErrOfferingUnavailable
		}
		intent.ID, err = newUUID()
		if err != nil {
			return RootDiskIntent{}, err
		}
		if intent.TemplateID != "" {
			err = tx.QueryRow(ctx, `INSERT INTO latticeve.vm_root_disk_intents
					(id,vm_id,create_job_id,vm_generation,host_id,storage_pool_id,size_bytes,template_id,raw_size_bytes,raw_sha256)
					SELECT $1,$2,$3,$4,h.id,p.id,$7,$8,$9,$10 FROM latticeve.hosts h
					JOIN latticeve.storage_pools p ON p.zone_id=h.zone_id
					JOIN latticeve.zones z ON z.id=h.zone_id
					JOIN latticeve.templates t ON t.id=$8::uuid
					WHERE h.id=$5 AND p.id=$6 AND h.state='enabled' AND h.last_heartbeat_at IS NOT NULL
						AND p.state='enabled' AND z.state='enabled'
						AND (h.architecture = '' OR h.architecture = t.architecture)
					FOR SHARE OF h,p,z
					RETURNING host_id::text, storage_pool_id::text`,
				intent.ID, intent.VMID, jobID, intent.VMGeneration, hostID, poolID, intent.SizeBytes,
				intent.TemplateID, intent.RawSizeBytes, digest).
				Scan(&intent.HostID, &intent.StoragePoolID)
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO latticeve.vm_root_disk_intents
					(id,vm_id,create_job_id,vm_generation,host_id,storage_pool_id,size_bytes,template_id,raw_size_bytes,raw_sha256)
					SELECT $1,$2,$3,$4,h.id,p.id,$7,NULL,NULL,NULL FROM latticeve.hosts h
					JOIN latticeve.storage_pools p ON p.zone_id=h.zone_id
					JOIN latticeve.zones z ON z.id=h.zone_id
					WHERE h.id=$5 AND p.id=$6 AND h.state='enabled' AND h.last_heartbeat_at IS NOT NULL
						AND p.state='enabled' AND z.state='enabled'
					FOR SHARE OF h,p,z
					RETURNING host_id::text, storage_pool_id::text`,
				intent.ID, intent.VMID, jobID, intent.VMGeneration, hostID, poolID, intent.SizeBytes).
				Scan(&intent.HostID, &intent.StoragePoolID)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return RootDiskIntent{}, catalog.ErrInvalidState
		}
		if err != nil {
			return RootDiskIntent{}, err
		}
	default:
		return RootDiskIntent{}, err
	}
	if len(digest) == sha256.Size {
		copy(intent.RawSHA256[:], digest)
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
