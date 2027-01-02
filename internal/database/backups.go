package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/backup"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	backupPolicyColumns = `id::text, project_id::text, name, source_type, source_id::text,
		backup_target_id::text, interval_minutes, retention_count, retention_days,
		quiesce, enabled, last_run_at, next_run_at, last_error, created_at, updated_at`
	backupColumns = `id::text, project_id::text, coalesce(policy_id::text, ''), backup_target_id::text,
		source_type, source_id::text, source_name, coalesce(source_zone_id::text, ''), coalesce(source_host_id::text, ''),
		name, object_key, size_bytes, sha256, state, error, created_at, completed_at, updated_at`
)

func scanBackupPolicy(row interface{ Scan(...any) error }) (catalog.BackupPolicy, error) {
	var p catalog.BackupPolicy
	err := row.Scan(
		&p.ID, &p.ProjectID, &p.Name, &p.SourceType, &p.SourceID,
		&p.BackupTargetID, &p.IntervalMinutes, &p.RetentionCount, &p.RetentionDays,
		&p.Quiesce, &p.Enabled, &p.LastRunAt, &p.NextRunAt, &p.LastError,
		&p.CreatedAt, &p.UpdatedAt,
	)
	return p, err
}

func scanBackup(row interface{ Scan(...any) error }) (catalog.Backup, error) {
	var b catalog.Backup
	err := row.Scan(
		&b.ID, &b.ProjectID, &b.PolicyID, &b.BackupTargetID,
		&b.SourceType, &b.SourceID, &b.SourceName, &b.SourceZoneID, &b.SourceHostID,
		&b.Name, &b.ObjectKey, &b.SizeBytes, &b.SHA256, &b.State, &b.Error,
		&b.CreatedAt, &b.CompletedAt, &b.UpdatedAt,
	)
	return b, err
}

func validBackupName(name string) bool {
	n := strings.TrimSpace(name)
	return n != "" && len([]rune(n)) <= 128 && utf8.ValidString(n) && !strings.ContainsAny(n, "\r\n\x00")
}

func validBackupSourceType(st string) bool {
	return st == "vm" || st == "volume" || st == "k3s_cluster"
}

func resolveEnabledBackupTargetTx(ctx context.Context, tx pgx.Tx, requestedID string) (string, error) {
	req := strings.TrimSpace(requestedID)
	var id string
	var enabled bool
	var err error
	if req != "" {
		if !catalog.ValidUUID(req) {
			return "", fmt.Errorf("%w: backup_target_id must be a valid UUID", catalog.ErrInvalidSpecification)
		}
		err = tx.QueryRow(ctx, `SELECT id::text, enabled FROM latticeve.backup_targets WHERE id = $1::uuid`, req).Scan(&id, &enabled)
	} else {
		err = tx.QueryRow(ctx, `SELECT id::text, enabled FROM latticeve.backup_targets WHERE is_default = true AND enabled = true LIMIT 1`).Scan(&id, &enabled)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if req != "" {
			return "", fmt.Errorf("%w: backup target not found", catalog.ErrNotFound)
		}
		return "", fmt.Errorf("%w: no default enabled backup target configured", catalog.ErrConflict)
	}
	if err != nil {
		return "", err
	}
	if !enabled {
		return "", fmt.Errorf("%w: backup target is disabled", catalog.ErrConflict)
	}
	return id, nil
}

func ensureBackupSourceExistsTx(ctx context.Context, tx pgx.Tx, projectID, sourceType, sourceID string) error {
	var exists bool
	var err error
	switch sourceType {
	case "vm":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $1::uuid AND project_id = $2::uuid AND state NOT IN ('deleting','deleted'))`, sourceID, projectID).Scan(&exists)
	case "volume":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.volumes WHERE id = $1::uuid AND project_id = $2::uuid AND state NOT IN ('deleting','deleted'))`, sourceID, projectID).Scan(&exists)
	case "k3s_cluster":
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_clusters WHERE id = $1::uuid AND project_id = $2::uuid AND state NOT IN ('deleting','deleted'))`, sourceID, projectID).Scan(&exists)
	default:
		return fmt.Errorf("%w: source_type must be vm, volume, or k3s_cluster", catalog.ErrInvalidSpecification)
	}
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %s %s not found in project", catalog.ErrNotFound, sourceType, sourceID)
	}
	return nil
}

func insertBackupStorageJobTx(ctx context.Context, tx pgx.Tx, projectID, hostID, resourceID, action string, task catalog.HostStorageTask) (string, error) {
	// Never persist decrypted credentials inside jobs.request.
	task.Kind = action
	task.BackupTarget = nil
	request, err := json.Marshal(task)
	if err != nil {
		return "", err
	}
	id, err := newUUID()
	if err != nil {
		return "", err
	}
	key, err := newUUID()
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, host_id, max_attempts)
		VALUES ($1::uuid, $2::uuid, 'storage', $3::uuid, $4, $5, $6::jsonb, $7::uuid, 5)`,
		id, projectID, resourceID, action, "storage:"+action+":"+key, string(request), hostID)
	if err != nil {
		return "", err
	}
	return id, nil
}

func (c *Catalog) ListBackupPolicies(ctx context.Context, projectID string) ([]catalog.BackupPolicy, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+backupPolicyColumns+`
		FROM latticeve.backup_policies
		WHERE project_id = $1::uuid
		ORDER BY lower(name) ASC, id ASC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.BackupPolicy, 0)
	for rows.Next() {
		item, err := scanBackupPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) GetBackupPolicy(ctx context.Context, projectID, policyID string) (catalog.BackupPolicy, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.BackupPolicy{}, catalog.ErrInvalidSpecification
	}
	item, err := scanBackupPolicy(c.pool.QueryRow(ctx, `SELECT `+backupPolicyColumns+`
		FROM latticeve.backup_policies WHERE id = $1::uuid AND project_id = $2::uuid`, policyID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupPolicy{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) CreateBackupPolicy(ctx context.Context, spec catalog.BackupPolicySpec) (catalog.BackupPolicy, error) {
	name := strings.TrimSpace(spec.Name)
	sourceType := strings.ToLower(strings.TrimSpace(spec.SourceType))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SourceID) ||
		!validBackupName(name) || !validBackupSourceType(sourceType) ||
		spec.IntervalMinutes < 15 || spec.IntervalMinutes > 43200 ||
		spec.RetentionCount < 1 || spec.RetentionCount > 100 ||
		spec.RetentionDays < 0 || spec.RetentionDays > 3650 {
		return catalog.BackupPolicy{}, fmt.Errorf("%w: invalid backup policy specification", catalog.ErrInvalidSpecification)
	}
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.BackupPolicy{}, err
	}
	defer tx.Rollback(context.Background())

	targetID, err := resolveEnabledBackupTargetTx(ctx, tx, spec.BackupTargetID)
	if err != nil {
		return catalog.BackupPolicy{}, err
	}
	if err := ensureBackupSourceExistsTx(ctx, tx, spec.ProjectID, sourceType, spec.SourceID); err != nil {
		return catalog.BackupPolicy{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.BackupPolicy{}, err
	}
	created, err := scanBackupPolicy(tx.QueryRow(ctx, `INSERT INTO latticeve.backup_policies
		(id, project_id, name, source_type, source_id, backup_target_id, interval_minutes, retention_count, retention_days, quiesce, enabled, next_run_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5::uuid, $6::uuid, $7, $8, $9, $10, $11, clock_timestamp() + make_interval(mins => $7::int))
		RETURNING `+backupPolicyColumns,
		id, spec.ProjectID, name, sourceType, spec.SourceID, targetID, spec.IntervalMinutes, spec.RetentionCount, spec.RetentionDays, spec.Quiesce, enabled))
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.BackupPolicy{}, fmt.Errorf("%w: backup policy name already exists in project", catalog.ErrConflict)
		}
		return catalog.BackupPolicy{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.BackupPolicy{}, err
	}
	return created, nil
}

func (c *Catalog) UpdateBackupPolicy(ctx context.Context, projectID, policyID string, spec catalog.BackupPolicyUpdateSpec) (catalog.BackupPolicy, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.BackupPolicy{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.BackupPolicy{}, err
	}
	defer tx.Rollback(context.Background())

	cur, err := scanBackupPolicy(tx.QueryRow(ctx, `SELECT `+backupPolicyColumns+`
		FROM latticeve.backup_policies WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, policyID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupPolicy{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.BackupPolicy{}, err
	}
	if spec.Name != nil {
		cur.Name = strings.TrimSpace(*spec.Name)
	}
	if spec.BackupTargetID != nil {
		targetID, err := resolveEnabledBackupTargetTx(ctx, tx, *spec.BackupTargetID)
		if err != nil {
			return catalog.BackupPolicy{}, err
		}
		cur.BackupTargetID = targetID
	}
	if spec.IntervalMinutes != nil {
		cur.IntervalMinutes = *spec.IntervalMinutes
	}
	if spec.RetentionCount != nil {
		cur.RetentionCount = *spec.RetentionCount
	}
	if spec.RetentionDays != nil {
		cur.RetentionDays = *spec.RetentionDays
	}
	if spec.Quiesce != nil {
		cur.Quiesce = *spec.Quiesce
	}
	if spec.Enabled != nil {
		cur.Enabled = *spec.Enabled
	}
	if !validBackupName(cur.Name) || cur.IntervalMinutes < 15 || cur.IntervalMinutes > 43200 ||
		cur.RetentionCount < 1 || cur.RetentionCount > 100 || cur.RetentionDays < 0 || cur.RetentionDays > 3650 {
		return catalog.BackupPolicy{}, fmt.Errorf("%w: invalid backup policy specification", catalog.ErrInvalidSpecification)
	}
	updated, err := scanBackupPolicy(tx.QueryRow(ctx, `UPDATE latticeve.backup_policies SET
		name = $3, backup_target_id = $4::uuid, interval_minutes = $5, retention_count = $6,
		retention_days = $7, quiesce = $8, enabled = $9, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND project_id = $2::uuid
		RETURNING `+backupPolicyColumns,
		policyID, projectID, cur.Name, cur.BackupTargetID, cur.IntervalMinutes, cur.RetentionCount, cur.RetentionDays, cur.Quiesce, cur.Enabled))
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.BackupPolicy{}, fmt.Errorf("%w: backup policy name already exists in project", catalog.ErrConflict)
		}
		return catalog.BackupPolicy{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.BackupPolicy{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteBackupPolicy(ctx context.Context, projectID, policyID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.backup_policies WHERE id = $1::uuid AND project_id = $2::uuid`, policyID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListDueBackupPolicies(ctx context.Context) ([]string, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text FROM latticeve.backup_policies
		WHERE enabled = true AND next_run_at <= clock_timestamp()
		ORDER BY next_run_at ASC, id ASC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (c *Catalog) ExecuteBackupPolicy(ctx context.Context, policyID string) error {
	if !catalog.ValidUUID(policyID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	// Claim the due policy atomically. A concurrent scheduler tick blocks on the
	// row update and then re-evaluates the due predicate, so it cannot create a
	// duplicate backup for the same interval.
	p, err := scanBackupPolicy(tx.QueryRow(ctx, `UPDATE latticeve.backup_policies
		SET next_run_at = clock_timestamp() + make_interval(mins => interval_minutes),
		    updated_at = clock_timestamp()
		WHERE id = $1::uuid AND enabled = true AND next_run_at <= clock_timestamp()
		RETURNING `+backupPolicyColumns, policyID))
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	actor := catalog.Principal{Issuer: "system", Subject: "backup-scheduler", Type: "system"}
	_, runErr := c.runPolicyAndPrune(ctx, actor, p)
	return runErr
}

func (c *Catalog) RunBackupPolicyNow(ctx context.Context, actor catalog.Principal, projectID, policyID string) (catalog.Backup, error) {
	p, err := c.GetBackupPolicy(ctx, projectID, policyID)
	if err != nil {
		return catalog.Backup{}, err
	}
	return c.runPolicyAndPrune(ctx, actor, p)
}

func (c *Catalog) runPolicyAndPrune(ctx context.Context, actor catalog.Principal, p catalog.BackupPolicy) (catalog.Backup, error) {
	bkName := fmt.Sprintf("%s-%s", p.Name, time.Now().UTC().Format("20060102-150405"))
	if len([]rune(bkName)) > 128 {
		bkName = string([]rune(bkName)[:128])
	}
	created, err := c.CreateBackup(ctx, actor, catalog.BackupCreateSpec{
		ProjectID:      p.ProjectID,
		PolicyID:       p.ID,
		BackupTargetID: p.BackupTargetID,
		SourceType:     p.SourceType,
		SourceID:       p.SourceID,
		Name:           bkName,
		Quiesce:        p.Quiesce,
	})
	lastErr := ""
	if err != nil {
		lastErr = sanitizeImportError(err.Error())
	}
	if _, updateErr := c.pool.Exec(ctx, `UPDATE latticeve.backup_policies
		SET last_run_at = clock_timestamp(),
		    next_run_at = clock_timestamp() + make_interval(mins => $2::int),
		    last_error = $3,
		    updated_at = clock_timestamp()
		WHERE id = $1::uuid`, p.ID, p.IntervalMinutes, lastErr); updateErr != nil {
		if err != nil {
			return catalog.Backup{}, errors.Join(err, updateErr)
		}
		return catalog.Backup{}, updateErr
	}
	if err != nil {
		return catalog.Backup{}, err
	}
	c.prunePolicyBackups(ctx, actor, p)
	return created, nil
}

func (c *Catalog) prunePolicyBackups(ctx context.Context, actor catalog.Principal, p catalog.BackupPolicy) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, created_at FROM latticeve.backups
		WHERE policy_id = $1::uuid AND project_id = $2::uuid AND state = 'ready'
		ORDER BY created_at DESC, id DESC`, p.ID, p.ProjectID)
	if err != nil {
		return
	}
	type row struct {
		id        string
		createdAt time.Time
	}
	var ready []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.createdAt); err == nil {
			ready = append(ready, r)
		}
	}
	rows.Close()
	cutoff := time.Now().UTC().AddDate(0, 0, -p.RetentionDays)
	for i, r := range ready {
		overCount := p.RetentionCount > 0 && i >= p.RetentionCount
		overAge := p.RetentionDays > 0 && r.createdAt.Before(cutoff)
		if overCount || overAge {
			_, _ = c.DeleteBackup(ctx, actor, p.ProjectID, r.id)
		}
	}
}

func (c *Catalog) ListBackups(ctx context.Context, projectID string) ([]catalog.Backup, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+backupColumns+`
		FROM latticeve.backups
		WHERE project_id = $1::uuid AND state <> 'deleted'
		ORDER BY created_at DESC, id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.Backup, 0)
	for rows.Next() {
		item, err := scanBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) GetBackup(ctx context.Context, projectID, backupID string) (catalog.Backup, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(backupID) {
		return catalog.Backup{}, catalog.ErrInvalidSpecification
	}
	item, err := scanBackup(c.pool.QueryRow(ctx, `SELECT `+backupColumns+`
		FROM latticeve.backups WHERE id = $1::uuid AND project_id = $2::uuid AND state <> 'deleted'`, backupID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Backup{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) CreateBackup(ctx context.Context, actor catalog.Principal, spec catalog.BackupCreateSpec) (catalog.Backup, error) {
	sourceType := strings.ToLower(strings.TrimSpace(spec.SourceType))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SourceID) || !validBackupSourceType(sourceType) {
		return catalog.Backup{}, fmt.Errorf("%w: valid project_id, source_id, and source_type (vm, volume, k3s_cluster) are required", catalog.ErrInvalidSpecification)
	}
	if spec.PolicyID != "" && !catalog.ValidUUID(spec.PolicyID) {
		return catalog.Backup{}, fmt.Errorf("%w: policy_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = fmt.Sprintf("%s-backup-%s", sourceType, time.Now().UTC().Format("20060102-150405"))
	}
	if !validBackupName(name) {
		return catalog.Backup{}, fmt.Errorf("%w: name must be 1-128 characters", catalog.ErrInvalidSpecification)
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Backup{}, err
	}
	defer tx.Rollback(context.Background())

	targetID, err := resolveEnabledBackupTargetTx(ctx, tx, spec.BackupTargetID)
	if err != nil {
		return catalog.Backup{}, err
	}
	backupID, err := newUUID()
	if err != nil {
		return catalog.Backup{}, err
	}
	objectKey := fmt.Sprintf("projects/%s/%s/%s/%s", strings.ToLower(spec.ProjectID), sourceType, strings.ToLower(spec.SourceID), strings.ToLower(backupID))

	var (
		sourceName   string
		sourceZoneID string
		sourceHostID string
		poolID       string
		poolPath     string
		manifest     map[string]any
		storageTask  catalog.HostStorageTask
		initialState = "queued"
	)

	switch sourceType {
	case "vm":
		var runtime, firmware, offeringID, networkID, rootDiskID, templateID, vmState string
		var cpus int
		var memBytes, diskBytes int64
		var tpmEnabled bool
		err = tx.QueryRow(ctx, `SELECT vm.name, coalesce(vm.host_id::text,''), coalesce(vm.storage_pool_id::text,''),
				vm.runtime, vm.firmware, vm.tpm_enabled, vm.offering_id::text, coalesce(vm.template_id::text,''),
				coalesce(vm.root_disk_id::text,''), vm.cpus, vm.memory_bytes, vm.root_disk_bytes,
				coalesce(h.zone_id::text,''), coalesce((SELECT np.network_id::text FROM latticeve.network_ports np WHERE np.owner_type='vm' AND np.owner_id=vm.id ORDER BY np.nic_index LIMIT 1),''), vm.state
			FROM latticeve.virtual_machines vm
			LEFT JOIN latticeve.hosts h ON h.id = vm.host_id
			WHERE vm.id = $1::uuid AND vm.project_id = $2::uuid AND vm.state NOT IN ('deleting','deleted')`,
			spec.SourceID, spec.ProjectID).Scan(
			&sourceName, &sourceHostID, &poolID, &runtime, &firmware, &tpmEnabled,
			&offeringID, &templateID, &rootDiskID, &cpus, &memBytes, &diskBytes,
			&sourceZoneID, &networkID, &vmState,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Backup{}, fmt.Errorf("%w: VM not found", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.Backup{}, err
		}
		if sourceHostID == "" || poolID == "" || rootDiskID == "" {
			return catalog.Backup{}, fmt.Errorf("%w: VM has no placed host, storage pool, or root disk yet", catalog.ErrConflict)
		}
		if spec.Quiesce && runtime == "firecracker" {
			return catalog.Backup{}, fmt.Errorf("%w: filesystem quiescing (quiesce=true) is not supported for Firecracker VMs", catalog.ErrUnsupportedFeature)
		}
		poolPath, err = hostPoolPathTx(ctx, tx, sourceHostID, poolID)
		if err != nil {
			return catalog.Backup{}, err
		}
		manifest = map[string]any{
			"source_type": "vm", "source_id": spec.SourceID, "source_name": sourceName,
			"zone_id": sourceZoneID, "host_id": sourceHostID, "storage_pool_id": poolID,
			"runtime": runtime, "firmware": firmware, "tpm_enabled": tpmEnabled,
			"offering_id": offeringID, "template_id": templateID, "network_id": networkID,
			"root_disk_id": rootDiskID, "cpus": cpus, "memory_bytes": memBytes, "root_disk_bytes": diskBytes,
		}
		storageTask = catalog.HostStorageTask{
			ProjectID:     spec.ProjectID,
			VMID:          spec.SourceID,
			VMName:        sourceName,
			Runtime:       runtime,
			RootDiskID:    rootDiskID,
			StoragePoolID: poolID,
			PoolPath:      poolPath,
			SizeBytes:     diskBytes,
			// Pause/freeze a running VM only while the host stages the local
			// point-in-time copy; stopped VMs need neither operation.
			Quiesce:          spec.Quiesce && vmState == "running",
			PauseVM:          vmState == "running",
			BackupID:         backupID,
			BackupTargetID:   targetID,
			BackupSourceType: "vm",
			BackupObjectKey:  objectKey,
		}

	case "volume":
		var format, attachedVMID, attachedState, attachedRuntime, attachedVMHost string
		var sizeBytes int64
		err = tx.QueryRow(ctx, `SELECT v.name, v.zone_id::text, coalesce(v.storage_pool_id::text,''),
				v.format, v.size_bytes, coalesce(v.attached_vm_id::text,''), coalesce(vm.host_id::text,''),
				coalesce(vm.state,''), coalesce(vm.runtime,'')
			FROM latticeve.volumes v
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = v.attached_vm_id
			WHERE v.id = $1::uuid AND v.project_id = $2::uuid AND v.state NOT IN ('deleting','deleted')`,
			spec.SourceID, spec.ProjectID).Scan(
			&sourceName, &sourceZoneID, &poolID, &format, &sizeBytes, &attachedVMID, &attachedVMHost,
			&attachedState, &attachedRuntime,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Backup{}, fmt.Errorf("%w: volume not found", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.Backup{}, err
		}
		if poolID == "" {
			return catalog.Backup{}, fmt.Errorf("%w: volume has no storage pool assigned", catalog.ErrConflict)
		}
		if spec.Quiesce && attachedVMID != "" && attachedRuntime == "firecracker" {
			return catalog.Backup{}, fmt.Errorf("%w: filesystem quiescing (quiesce=true) is not supported for volumes attached to Firecracker VMs", catalog.ErrUnsupportedFeature)
		}
		sourceHostID, err = selectHostForStoragePool(ctx, tx, attachedVMHost, sourceZoneID, poolID)
		if err != nil {
			return catalog.Backup{}, fmt.Errorf("%w: no online host available for volume storage pool", catalog.ErrConflict)
		}
		canPauseVM := attachedVMID != "" && attachedState == "running" && strings.EqualFold(sourceHostID, attachedVMHost)
		poolPath, err = hostPoolPathTx(ctx, tx, sourceHostID, poolID)
		if err != nil {
			return catalog.Backup{}, err
		}
		manifest = map[string]any{
			"source_type": "volume", "source_id": spec.SourceID, "source_name": sourceName,
			"zone_id": sourceZoneID, "storage_pool_id": poolID,
			"format": format, "size_bytes": sizeBytes,
		}
		storageTask = catalog.HostStorageTask{
			ProjectID:        spec.ProjectID,
			VolumeID:         spec.SourceID,
			VMID:             attachedVMID,
			Runtime:          attachedRuntime,
			Format:           format,
			SizeBytes:        sizeBytes,
			Quiesce:          spec.Quiesce && canPauseVM && attachedRuntime != "firecracker",
			PauseVM:          canPauseVM,
			StoragePoolID:    poolID,
			PoolPath:         poolPath,
			BackupID:         backupID,
			BackupTargetID:   targetID,
			BackupSourceType: "volume",
			BackupObjectKey:  objectKey,
		}

	case "k3s_cluster":
		var k3sVersion, networkID, arch, runtime string
		var cpCount, workerCount int
		err = tx.QueryRow(ctx, `SELECT name, k3s_version, network_id::text, architecture, runtime, control_plane_count, worker_count
			FROM latticeve.k3s_clusters
			WHERE id = $1::uuid AND project_id = $2::uuid AND state NOT IN ('deleting','deleted')`,
			spec.SourceID, spec.ProjectID).Scan(
			&sourceName, &k3sVersion, &networkID, &arch, &runtime, &cpCount, &workerCount,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Backup{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.Backup{}, err
		}
		manifest = map[string]any{
			"source_type": "k3s_cluster", "source_id": spec.SourceID, "source_name": sourceName,
			"k3s_version": k3sVersion, "network_id": networkID, "architecture": arch,
			"runtime": runtime, "control_plane_count": cpCount, "worker_count": workerCount,
		}
		// The manifest is uploaded synchronously below; keep the row in a
		// non-ready state until the upload succeeds.
		initialState = "running"
	}

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return catalog.Backup{}, err
	}
	var sizeBytes int64
	var digest string
	var completedAt *time.Time

	created, err := scanBackup(tx.QueryRow(ctx, `INSERT INTO latticeve.backups
		(id, project_id, policy_id, backup_target_id, source_type, source_id, source_name,
		 source_zone_id, source_host_id, name, object_key, size_bytes, sha256, manifest, state, completed_at)
		VALUES ($1::uuid, $2::uuid, NULLIF($3,'')::uuid, $4::uuid, $5, $6::uuid, $7,
		        NULLIF($8,'')::uuid, NULLIF($9,'')::uuid, $10, $11, $12, $13, $14::jsonb, $15, $16)
		RETURNING `+backupColumns,
		backupID, spec.ProjectID, spec.PolicyID, targetID, sourceType, spec.SourceID, sourceName,
		sourceZoneID, sourceHostID, name, objectKey, sizeBytes, digest, string(manifestBytes), initialState, completedAt))
	if err != nil {
		return catalog.Backup{}, mapConflict(err)
	}

	if sourceType == "vm" || sourceType == "volume" {
		if _, err := insertBackupStorageJobTx(ctx, tx, spec.ProjectID, sourceHostID, backupID, "backup_create", storageTask); err != nil {
			return catalog.Backup{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Backup{}, err
	}
	if sourceType == "vm" || sourceType == "volume" {
		c.notifyTaskQueued(sourceHostID)
	}
	if sourceType == "k3s_cluster" {
		failUpload := func(uploadErr error) (catalog.Backup, error) {
			_, _ = c.pool.Exec(ctx, `UPDATE latticeve.backups
				SET state = 'error', error = $3, updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'running'`,
				created.ID, spec.ProjectID, sanitizeImportError(uploadErr.Error()))
			return catalog.Backup{}, fmt.Errorf("upload k3s backup manifest: %w", uploadErr)
		}
		creds, credErr := c.GetBackupTargetCredentials(ctx, targetID)
		if credErr != nil {
			return failUpload(credErr)
		}
		repo, repoErr := backup.NewRepository(creds)
		if repoErr != nil {
			return failUpload(repoErr)
		}
		sum := sha256.Sum256(manifestBytes)
		digest = hex.EncodeToString(sum[:])
		sizeBytes = int64(len(manifestBytes))
		uploadCtx, uploadCancel := context.WithTimeout(ctx, 30*time.Second)
		defer uploadCancel()
		if _, _, err := repo.PutBytes(uploadCtx, objectKey+"/manifest.json", manifestBytes, "application/json"); err != nil {
			return failUpload(err)
		}
		updated, err := scanBackup(c.pool.QueryRow(ctx, `UPDATE latticeve.backups
			SET state = 'ready', error = '', size_bytes = $3, sha256 = $4,
				completed_at = clock_timestamp(), updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'running'
			RETURNING `+backupColumns, created.ID, spec.ProjectID, sizeBytes, digest))
		if err != nil {
			return failUpload(err)
		}
		created = updated
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    spec.ProjectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "backup",
		Action:       "backup.create",
		ResourceType: "backup",
		ResourceID:   created.ID,
		Level:        "info",
		Message:      fmt.Sprintf("Queued backup %s for %s %s", created.Name, sourceType, sourceName),
	})
	return created, nil
}

func (c *Catalog) RestoreBackup(ctx context.Context, actor catalog.Principal, spec catalog.BackupRestoreSpec) (catalog.BackupRestoreResult, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.BackupID) || !validBackupName(name) {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: valid project_id, backup_id, and name are required", catalog.ErrInvalidSpecification)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.BackupRestoreResult{}, err
	}
	defer tx.Rollback(context.Background())

	var (
		b           catalog.Backup
		manifestRaw []byte
	)
	err = tx.QueryRow(ctx, `SELECT `+backupColumns+`, manifest
		FROM latticeve.backups WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`,
		spec.BackupID, spec.ProjectID).Scan(
		&b.ID, &b.ProjectID, &b.PolicyID, &b.BackupTargetID,
		&b.SourceType, &b.SourceID, &b.SourceName, &b.SourceZoneID, &b.SourceHostID,
		&b.Name, &b.ObjectKey, &b.SizeBytes, &b.SHA256, &b.State, &b.Error,
		&b.CreatedAt, &b.CompletedAt, &b.UpdatedAt, &manifestRaw,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupRestoreResult{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.BackupRestoreResult{}, err
	}
	if b.State != "ready" {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: backup must be in ready state to restore (current: %q)", catalog.ErrConflict, b.State)
	}
	var manifest map[string]any
	_ = json.Unmarshal(manifestRaw, &manifest)

	strField := func(k string) string {
		if v, ok := manifest[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	int64Field := func(k string) int64 {
		if v, ok := manifest[k].(float64); ok {
			return int64(v)
		}
		return 0
	}
	boolField := func(k string) bool {
		if v, ok := manifest[k].(bool); ok {
			return v
		}
		return false
	}

	targetZoneID := strings.TrimSpace(spec.ZoneID)
	targetPoolID := strings.TrimSpace(spec.StoragePoolID)
	targetHostID := strings.TrimSpace(spec.HostID)
	if targetZoneID != "" && !catalog.ValidUUID(targetZoneID) {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: zone_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if targetPoolID != "" && !catalog.ValidUUID(targetPoolID) {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: storage_pool_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if targetHostID != "" && !catalog.ValidUUID(targetHostID) {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: host_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if targetZoneID == "" {
		switch {
		case targetPoolID != "":
			var poolZone, poolState string
			err := tx.QueryRow(ctx, `SELECT zone_id::text, state FROM latticeve.storage_pools WHERE id = $1::uuid`, targetPoolID).Scan(&poolZone, &poolState)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target storage pool not found", catalog.ErrNotFound)
			}
			if err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			if poolState != "enabled" {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target storage pool is not enabled", catalog.ErrConflict)
			}
			targetZoneID = poolZone
		case targetHostID != "":
			var hostZone, hostState string
			var ready bool
			err := tx.QueryRow(ctx, `SELECT zone_id::text, state, last_heartbeat_at IS NOT NULL FROM latticeve.hosts WHERE id = $1::uuid`, targetHostID).Scan(&hostZone, &hostState, &ready)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target host not found", catalog.ErrNotFound)
			}
			if err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			if hostState != "enabled" || !ready {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target host is offline or disabled", catalog.ErrConflict)
			}
			targetZoneID = hostZone
		default:
			targetZoneID = strField("zone_id")
		}
	}
	if targetZoneID == "" || !catalog.ValidUUID(targetZoneID) {
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target zone_id is required to restore this backup", catalog.ErrInvalidSpecification)
	}

	selectTargetPoolHost := func(preferredPool string) (string, string, string, error) {
		pool := targetPoolID
		if pool == "" && targetZoneID == strField("zone_id") {
			pool = preferredPool
		}
		if pool != "" {
			var poolZone, poolState string
			err := tx.QueryRow(ctx, `SELECT zone_id::text, state FROM latticeve.storage_pools WHERE id = $1::uuid`, pool).Scan(&poolZone, &poolState)
			if errors.Is(err, pgx.ErrNoRows) {
				return "", "", "", fmt.Errorf("%w: target storage pool not found", catalog.ErrNotFound)
			}
			if err != nil {
				return "", "", "", err
			}
			if poolState != "enabled" {
				return "", "", "", fmt.Errorf("%w: target storage pool is not enabled", catalog.ErrConflict)
			}
			if !strings.EqualFold(poolZone, targetZoneID) {
				return "", "", "", fmt.Errorf("%w: target storage pool is not in the requested zone", catalog.ErrConflict)
			}
		}
		if pool == "" {
			err := tx.QueryRow(ctx, `SELECT sp.id::text FROM latticeve.storage_pools sp
				WHERE sp.zone_id = $1::uuid AND sp.state = 'enabled'
				ORDER BY sp.name ASC, sp.id ASC LIMIT 1`, targetZoneID).Scan(&pool)
			if err != nil {
				return "", "", "", fmt.Errorf("%w: no enabled storage pool in target zone", catalog.ErrConflict)
			}
		}
		host := ""
		if targetHostID != "" {
			var ok bool
			err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM latticeve.host_storage_pools hsp
				JOIN latticeve.hosts h ON h.id = hsp.host_id
				WHERE hsp.host_id = $1::uuid AND hsp.storage_pool_id = $2::uuid AND hsp.state = 'enabled'
					AND h.state = 'enabled' AND h.last_heartbeat_at IS NOT NULL AND h.zone_id = $3::uuid
			)`, targetHostID, pool, targetZoneID).Scan(&ok)
			if err != nil {
				return "", "", "", err
			}
			if !ok {
				return "", "", "", fmt.Errorf("%w: target host is not an online host for the target storage pool in the target zone", catalog.ErrConflict)
			}
			host = targetHostID
		} else {
			var err error
			host, err = selectHostForStoragePool(ctx, tx, "", targetZoneID, pool)
			if err != nil {
				return "", "", "", fmt.Errorf("%w: no online host mounted to target storage pool", catalog.ErrConflict)
			}
		}
		pPath, err := hostPoolPathTx(ctx, tx, host, pool)
		if err != nil {
			return "", "", "", err
		}
		return pool, host, pPath, nil
	}

	var res catalog.BackupRestoreResult
	var notifyHostID string
	switch b.SourceType {
	case "volume":
		format := strField("format")
		if format == "" {
			format = "raw"
		}
		if format != "raw" && format != "qcow2" {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: backup volume format %q is not supported", catalog.ErrInvalidSpecification, format)
		}
		sizeBytes := int64Field("size_bytes")
		if sizeBytes < minVolumeSizeBytes {
			sizeBytes = minVolumeSizeBytes
		}
		if sizeBytes <= 0 || sizeBytes%512 != 0 {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: backup volume size must be 512-byte aligned", catalog.ErrInvalidSpecification)
		}
		if err := c.checkStorageQuotaTx(ctx, tx, spec.ProjectID, sizeBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		poolID, hostID, poolPath, err := selectTargetPoolHost(strField("storage_pool_id"))
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		volID, err := newUUID()
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		var vol catalog.Volume
		err = tx.QueryRow(ctx, `INSERT INTO latticeve.volumes
			(id, project_id, zone_id, storage_pool_id, name, size_bytes, format, state)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, 'creating')
			RETURNING id::text, project_id::text, zone_id::text, coalesce(storage_pool_id::text,''), name, size_bytes, format, state, coalesce(attached_vm_id::text,''), device_name, created_at, updated_at`,
			volID, spec.ProjectID, targetZoneID, poolID, name, sizeBytes, format).
			Scan(&vol.ID, &vol.ProjectID, &vol.ZoneID, &vol.StoragePoolID, &vol.Name,
				&vol.SizeBytes, &vol.Format, &vol.State, &vol.AttachedVMID, &vol.DeviceName,
				&vol.CreatedAt, &vol.UpdatedAt)
		if err != nil {
			return catalog.BackupRestoreResult{}, mapConflict(err)
		}
		jobID, err := insertBackupStorageJobTx(ctx, tx, spec.ProjectID, hostID, b.ID, "backup_restore", catalog.HostStorageTask{
			ProjectID:        spec.ProjectID,
			VolumeID:         vol.ID,
			Format:           format,
			SizeBytes:        sizeBytes,
			StoragePoolID:    poolID,
			PoolPath:         poolPath,
			BackupID:         b.ID,
			BackupTargetID:   b.BackupTargetID,
			BackupSourceType: "volume",
			BackupObjectKey:  b.ObjectKey,
			BackupSHA256:     b.SHA256,
		})
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		res.Volume = &vol
		res.JobID = jobID
		notifyHostID = hostID

	case "vm":
		if _, err := authorizeVMCreate(ctx, tx, actor, spec.ProjectID); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		runtime := strField("runtime")
		if runtime == "" {
			runtime = "libvirt"
		}
		if runtime != "libvirt" && runtime != "firecracker" {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: unsupported VM runtime %q in backup manifest", catalog.ErrInvalidSpecification, runtime)
		}
		firmware := strField("firmware")
		if firmware == "" {
			firmware = "bios"
		}
		offeringID := strings.TrimSpace(spec.OfferingID)
		if offeringID == "" {
			offeringID = strField("offering_id")
		}
		if !catalog.ValidUUID(offeringID) {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: offering_id is required to restore VM backup", catalog.ErrInvalidSpecification)
		}
		var cpus int
		var memBytes, diskBytes int64
		err := tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes
			FROM latticeve.vm_offerings o
			WHERE o.id = $1::uuid AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $2::uuid)
			FOR SHARE OF o`, offeringID, spec.ProjectID).Scan(&cpus, &memBytes, &diskBytes)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: instance type not found or disabled", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if srcDisk := int64Field("root_disk_bytes"); srcDisk > diskBytes {
			diskBytes = srcDisk
		}
		if diskBytes <= 0 || diskBytes%512 != 0 {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: restored root disk size must be positive and 512-byte aligned", catalog.ErrOfferingUnavailable)
		}

		var tplPtr *string
		var tplArch string
		if tpl := strField("template_id"); tpl != "" {
			if !catalog.ValidUUID(tpl) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: template_id in backup manifest is invalid", catalog.ErrInvalidSpecification)
			}
			var tplMinCPUs int
			var tplMinMem, tplRawSize int64
			var tplFormat string
			err := tx.QueryRow(ctx, `SELECT minimum_cpus, minimum_memory_bytes, coalesce(raw_size_bytes, 0), format, architecture
				FROM latticeve.templates
				WHERE id = $1::uuid AND state = 'ready' AND (project_id IS NULL OR project_id = $2::uuid)
				FOR SHARE`, tpl, spec.ProjectID).Scan(&tplMinCPUs, &tplMinMem, &tplRawSize, &tplFormat, &tplArch)
			if errors.Is(err, pgx.ErrNoRows) {
				if runtime == "firecracker" {
					return catalog.BackupRestoreResult{}, fmt.Errorf("%w: source template is not available to restore Firecracker VM backup (required for guest kernel)", catalog.ErrNotFound)
				}
				tplArch = ""
			} else if err != nil {
				return catalog.BackupRestoreResult{}, err
			} else {
				if cpus < tplMinCPUs || memBytes < tplMinMem {
					return catalog.BackupRestoreResult{}, fmt.Errorf("%w: instance type is too small for the backup's template", catalog.ErrOfferingUnavailable)
				}
				if tplRawSize > diskBytes {
					return catalog.BackupRestoreResult{}, fmt.Errorf("%w: root disk is smaller than the backup's template image", catalog.ErrOfferingUnavailable)
				}
				if runtime == "firecracker" && tplFormat != "" && tplFormat != "firecracker_ext4" {
					return catalog.BackupRestoreResult{}, fmt.Errorf("%w: Firecracker VM backup references a non-Firecracker template", catalog.ErrConflict)
				}
				if runtime == "libvirt" && tplFormat != "" && tplFormat != "raw" {
					return catalog.BackupRestoreResult{}, fmt.Errorf("%w: libvirt VM backup references an incompatible template format %q", catalog.ErrConflict, tplFormat)
				}
				tplPtr = &tpl
			}
		}

		if err := lockProjectQuotaTx(ctx, tx, spec.ProjectID); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		var usedInstances, usedCPUs int64
		var usedMemory int64
		if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0)
			FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, spec.ProjectID).
			Scan(&usedInstances, &usedCPUs, &usedMemory); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		usedDisk, err := storageUsedBytesTx(ctx, tx, spec.ProjectID)
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		limits := make(map[string]int64)
		qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, spec.ProjectID)
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		for qRows.Next() {
			var resource string
			var limit int64
			if err := qRows.Scan(&resource, &limit); err != nil {
				qRows.Close()
				return catalog.BackupRestoreResult{}, err
			}
			limits[resource] = limit
		}
		if err := qRows.Err(); err != nil {
			qRows.Close()
			return catalog.BackupRestoreResult{}, err
		}
		qRows.Close()
		if err := quotaExceededErr(limits, "instances", usedInstances, 1); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if err := quotaExceededErr(limits, "vcpus", usedCPUs, int64(cpus)); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if err := quotaExceededErr(limits, "memory_bytes", usedMemory, memBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if err := quotaExceededErr(limits, "storage_bytes", usedDisk, diskBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}

		poolID, hostID, poolPath, err := selectTargetPoolHost(strField("storage_pool_id"))
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if tplPtr != nil && strings.TrimSpace(tplArch) != "" {
			var hostArch string
			if err := tx.QueryRow(ctx, `SELECT coalesce(architecture, '') FROM latticeve.hosts WHERE id = $1::uuid`, hostID).Scan(&hostArch); err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			if ha := strings.ToLower(strings.TrimSpace(hostArch)); ha != "" && ha != strings.ToLower(strings.TrimSpace(tplArch)) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target host architecture %q does not match backup template architecture %q", catalog.ErrConflict, ha, tplArch)
			}
		}
		var capacityBytes, reservedBytes int64
		if err := tx.QueryRow(ctx, `SELECT capacity_bytes, reserved_bytes FROM latticeve.storage_pools WHERE id = $1::uuid FOR UPDATE`, poolID).
			Scan(&capacityBytes, &reservedBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if capacityBytes-reservedBytes < diskBytes {
			return catalog.BackupRestoreResult{}, fmt.Errorf("%w: target storage pool has %s available, but VM restore requires %s",
				catalog.ErrConflict, formatHumanBytes(capacityBytes-reservedBytes), formatHumanBytes(diskBytes))
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools SET reserved_bytes = reserved_bytes + $2, updated_at = clock_timestamp()
			WHERE id = $1::uuid`, poolID, diskBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}

		networkID := strings.TrimSpace(spec.NetworkID)
		if networkID == "" && targetZoneID == strField("zone_id") {
			networkID = strField("network_id")
		}
		var netZoneID string
		if networkID != "" {
			if !catalog.ValidUUID(networkID) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: network_id must be a valid UUID", catalog.ErrInvalidSpecification)
			}
			var netState string
			err := tx.QueryRow(ctx, `SELECT state, zone_id::text FROM latticeve.networks WHERE id = $1::uuid AND project_id = $2::uuid FOR SHARE`,
				networkID, spec.ProjectID).Scan(&netState, &netZoneID)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: network not found in project", catalog.ErrNotFound)
			}
			if err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			if netState == "deleting" || netState == "error" {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: network is in state %q", catalog.ErrConflict, netState)
			}
			if netZoneID != "" && !strings.EqualFold(netZoneID, targetZoneID) {
				return catalog.BackupRestoreResult{}, fmt.Errorf("%w: network belongs to a different zone than the restore target", catalog.ErrConflict)
			}
		}

		newVMID, err := newUUID()
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		newRootDiskID, err := newUUID()
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		vm, err := scanVMRow(tx.QueryRow(ctx, `INSERT INTO latticeve.virtual_machines
			(id, project_id, name, template_id, offering_id, runtime, firmware, tpm_enabled, state, cpus, memory_bytes, root_disk_bytes,
			 host_id, storage_pool_id, preferred_storage_pool_id, root_disk_id, desired_generation, observed_generation)
			VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5::uuid, $6, $7, $8, 'provisioning', $9, $10, $11,
			        $12::uuid, $13::uuid, $13::uuid, $14::uuid, 1, 0)
			RETURNING `+vmColumns,
			newVMID, spec.ProjectID, name, tplPtr, offeringID, runtime, firmware, boolField("tpm_enabled"),
			cpus, memBytes, diskBytes, hostID, poolID, newRootDiskID))
		if err != nil {
			return catalog.BackupRestoreResult{}, mapConflict(err)
		}
		if networkID != "" {
			portID, err := newUUID()
			if err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			portMAC := deterministicPortMAC("latticeve-vm-" + newVMID)
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, host_id)
				VALUES ($1::uuid, $2::uuid, $3::uuid, 'vm', $4::uuid, $5::macaddr, $6::uuid)`,
				portID, spec.ProjectID, networkID, newVMID, portMAC, hostID); err != nil {
				return catalog.BackupRestoreResult{}, mapConflict(err)
			}
			if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, spec.ProjectID, portID); err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			alloc, err := allocateAutoPortIPsInTx(ctx, tx, spec.ProjectID, networkID, portID, portMAC)
			if err != nil {
				return catalog.BackupRestoreResult{}, err
			}
			if alloc.IPv4 != "" || alloc.IPv6 != "" {
				netCfg := renderCloudInitNetworkConfig(portMAC, alloc)
				if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2 WHERE id = $1::uuid`, newVMID, netCfg); err != nil {
					return catalog.BackupRestoreResult{}, err
				}
			}
		}
		jobID, err := insertBackupStorageJobTx(ctx, tx, spec.ProjectID, hostID, b.ID, "backup_restore", catalog.HostStorageTask{
			ProjectID:        spec.ProjectID,
			VMID:             newVMID,
			VMName:           name,
			Runtime:          runtime,
			RootDiskID:       newRootDiskID,
			StoragePoolID:    poolID,
			PoolPath:         poolPath,
			SizeBytes:        diskBytes,
			BackupID:         b.ID,
			BackupTargetID:   b.BackupTargetID,
			BackupSourceType: "vm",
			BackupObjectKey:  b.ObjectKey,
			BackupSHA256:     b.SHA256,
		})
		if err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.vm_root_disk_intents
			(id, vm_id, create_job_id, vm_generation, host_id, storage_pool_id, size_bytes)
			VALUES ($1::uuid, $2::uuid, $3::uuid, 1, $4::uuid, $5::uuid, $6)`,
			newRootDiskID, newVMID, jobID, hostID, poolID, diskBytes); err != nil {
			return catalog.BackupRestoreResult{}, err
		}
		res.VM = &vm
		res.JobID = jobID
		notifyHostID = hostID

	default:
		return catalog.BackupRestoreResult{}, fmt.Errorf("%w: k3s_cluster backups store declarative manifests and etcd snapshots; restore clusters using the manifest", catalog.ErrUnsupportedFeature)
	}

	updatedBackup, err := scanBackup(tx.QueryRow(ctx, `UPDATE latticeve.backups
		SET state = 'restoring', updated_at = clock_timestamp()
		WHERE id = $1::uuid AND project_id = $2::uuid
		RETURNING `+backupColumns, b.ID, spec.ProjectID))
	if err != nil {
		return catalog.BackupRestoreResult{}, err
	}
	res.Backup = updatedBackup
	if err := tx.Commit(ctx); err != nil {
		return catalog.BackupRestoreResult{}, err
	}
	if notifyHostID != "" {
		c.notifyTaskQueued(notifyHostID)
	}
	return res, nil
}

func (c *Catalog) DeleteBackup(ctx context.Context, actor catalog.Principal, projectID, backupID string) (catalog.Backup, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(backupID) {
		return catalog.Backup{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Backup{}, err
	}
	defer tx.Rollback(context.Background())

	cur, err := scanBackup(tx.QueryRow(ctx, `SELECT `+backupColumns+`
		FROM latticeve.backups WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, backupID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Backup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Backup{}, err
	}
	if cur.State == "restoring" || cur.State == "running" {
		return catalog.Backup{}, fmt.Errorf("%w: cannot delete a backup while a backup or restore is in progress", catalog.ErrConflict)
	}
	if cur.State == "deleted" || cur.State == "deleting" {
		_ = tx.Commit(ctx)
		return cur, nil
	}
	if cur.State == "queued" {
		var runningCreate bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.jobs
			WHERE project_id = $1::uuid AND resource_id = $2::uuid AND resource_type = 'storage'
				AND action = 'backup_create' AND status = 'running'
		)`, projectID, backupID).Scan(&runningCreate); err != nil {
			return catalog.Backup{}, err
		}
		if runningCreate {
			return catalog.Backup{}, fmt.Errorf("%w: cannot delete a backup while its create job is running", catalog.ErrConflict)
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs
			SET status = 'failed', lease_owner = NULL, lease_until = NULL,
				last_error = 'backup deleted before execution', updated_at = now()
			WHERE project_id = $1::uuid AND resource_id = $2::uuid AND resource_type = 'storage'
				AND action = 'backup_create' AND status = 'queued'`, projectID, backupID); err != nil {
			return catalog.Backup{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.backups
			SET state = 'deleting', error = '', updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'queued'`, backupID, projectID); err != nil {
			return catalog.Backup{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Backup{}, err
		}
		if err := c.deleteBackupObjects(ctx, cur); err != nil {
			_, _ = c.pool.Exec(ctx, `UPDATE latticeve.backups
				SET state = 'error', error = $3, updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'`,
				backupID, projectID, sanitizeImportError(err.Error()))
			return catalog.Backup{}, err
		}
		updated, err := scanBackup(c.pool.QueryRow(ctx, `UPDATE latticeve.backups
			SET state = 'deleted', error = '', updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'
			RETURNING `+backupColumns, backupID, projectID))
		if err != nil {
			return catalog.Backup{}, err
		}
		return updated, nil
	}

	if cur.SourceHostID != "" && cur.SourceType != "k3s_cluster" && cur.State != "error" {
		var online bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1::uuid AND state = 'enabled' AND last_heartbeat_at IS NOT NULL)`, cur.SourceHostID).Scan(&online); err != nil {
			return catalog.Backup{}, err
		}
		if online {
			updated, err := scanBackup(tx.QueryRow(ctx, `UPDATE latticeve.backups SET state = 'deleting', updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid RETURNING `+backupColumns, backupID, projectID))
			if err != nil {
				return catalog.Backup{}, err
			}
			if _, err := insertBackupStorageJobTx(ctx, tx, projectID, cur.SourceHostID, backupID, "backup_delete", catalog.HostStorageTask{
				ProjectID:        projectID,
				BackupID:         backupID,
				BackupTargetID:   cur.BackupTargetID,
				BackupSourceType: cur.SourceType,
				BackupObjectKey:  cur.ObjectKey,
			}); err != nil {
				return catalog.Backup{}, err
			}
			if err := tx.Commit(ctx); err != nil {
				return catalog.Backup{}, err
			}
			c.notifyTaskQueued(cur.SourceHostID)
			return updated, nil
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.backups SET state = 'deleting', updated_at = clock_timestamp()
		WHERE id = $1::uuid AND project_id = $2::uuid`, backupID, projectID); err != nil {
		return catalog.Backup{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Backup{}, err
	}
	if err := c.deleteBackupObjects(ctx, cur); err != nil {
		_, _ = c.pool.Exec(ctx, `UPDATE latticeve.backups
			SET state = 'error', error = $3, updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'`,
			backupID, projectID, sanitizeImportError(err.Error()))
		return catalog.Backup{}, err
	}
	updated, err := scanBackup(c.pool.QueryRow(ctx, `UPDATE latticeve.backups
		SET state = 'deleted', error = '', updated_at = clock_timestamp()
		WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'
		RETURNING `+backupColumns, backupID, projectID))
	if err != nil {
		return catalog.Backup{}, err
	}
	_ = actor
	return updated, nil
}

func (c *Catalog) deleteBackupObjects(ctx context.Context, b catalog.Backup) error {
	creds, err := c.GetBackupTargetCredentials(ctx, b.BackupTargetID)
	if err != nil {
		return fmt.Errorf("load backup target credentials: %w", err)
	}
	repo, err := backup.NewRepository(creds)
	if err != nil {
		return fmt.Errorf("open backup repository: %w", err)
	}
	delCtx, delCancel := context.WithTimeout(ctx, 30*time.Second)
	defer delCancel()
	var errs []error
	for _, key := range []string{b.ObjectKey + "/disk.img", b.ObjectKey + "/manifest.json"} {
		if err := repo.Delete(delCtx, key); err != nil {
			errs = append(errs, fmt.Errorf("delete backup object %s: %w", key, err))
		}
	}
	return errors.Join(errs...)
}
