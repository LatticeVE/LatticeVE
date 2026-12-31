package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

const snapshotPolicyColumns = `id::text, project_id::text, name, target_type, target_id::text,
	interval_minutes, retention_count, retention_days, quiesce, enabled,
	last_run_at, next_run_at, last_error, created_at, updated_at`

func scanSnapshotPolicy(row interface{ Scan(...any) error }) (catalog.SnapshotPolicy, error) {
	var p catalog.SnapshotPolicy
	err := row.Scan(&p.ID, &p.ProjectID, &p.Name, &p.TargetType, &p.TargetID,
		&p.IntervalMinutes, &p.RetentionCount, &p.RetentionDays, &p.Quiesce, &p.Enabled,
		&p.LastRunAt, &p.NextRunAt, &p.LastError, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func (c *Catalog) ListSnapshotPolicies(ctx context.Context, projectID string) ([]catalog.SnapshotPolicy, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+snapshotPolicyColumns+`
		FROM latticeve.snapshot_policies
		WHERE project_id = $1
		ORDER BY name, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.SnapshotPolicy, 0)
	for rows.Next() {
		item, err := scanSnapshotPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateSnapshotPolicy(ctx context.Context, spec catalog.SnapshotPolicySpec) (catalog.SnapshotPolicy, error) {
	name := strings.TrimSpace(spec.Name)
	targetType := strings.ToLower(strings.TrimSpace(spec.TargetType))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.TargetID) ||
		name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsAny(name, "\r\n\x00") ||
		(targetType != "vm" && targetType != "volume") ||
		spec.IntervalMinutes < 15 || spec.IntervalMinutes > 43200 ||
		spec.RetentionCount < 1 || spec.RetentionCount > 100 ||
		spec.RetentionDays < 0 || spec.RetentionDays > 3650 {
		return catalog.SnapshotPolicy{}, catalog.ErrInvalidSpecification
	}

	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	defer tx.Rollback(context.Background())

	var exists bool
	if targetType == "vm" {
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting','deleted'))`,
			spec.TargetID, spec.ProjectID).Scan(&exists)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting','deleted'))`,
			spec.TargetID, spec.ProjectID).Scan(&exists)
	}
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	if !exists {
		return catalog.SnapshotPolicy{}, catalog.ErrNotFound
	}

	id, err := newUUID()
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	item, err := scanSnapshotPolicy(tx.QueryRow(ctx, `INSERT INTO latticeve.snapshot_policies
		(id, project_id, name, target_type, target_id, interval_minutes, retention_count, retention_days, quiesce, enabled, next_run_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, clock_timestamp() + make_interval(mins => $6::int))
		RETURNING `+snapshotPolicyColumns,
		id, spec.ProjectID, name, targetType, spec.TargetID, spec.IntervalMinutes, spec.RetentionCount, spec.RetentionDays, spec.Quiesce, enabled))
	if err != nil {
		return catalog.SnapshotPolicy{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	return item, nil
}

func (c *Catalog) UpdateSnapshotPolicy(ctx context.Context, projectID, policyID string, spec catalog.SnapshotPolicyUpdateSpec) (catalog.SnapshotPolicy, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.SnapshotPolicy{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	defer tx.Rollback(context.Background())

	cur, err := scanSnapshotPolicy(tx.QueryRow(ctx, `SELECT `+snapshotPolicyColumns+`
		FROM latticeve.snapshot_policies WHERE id = $1 AND project_id = $2 FOR UPDATE`, policyID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.SnapshotPolicy{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}

	if spec.Name != nil {
		name := strings.TrimSpace(*spec.Name)
		if name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsAny(name, "\r\n\x00") {
			return catalog.SnapshotPolicy{}, fmt.Errorf("%w: name must be 1-128 non-control characters", catalog.ErrInvalidSpecification)
		}
		cur.Name = name
	}
	if spec.IntervalMinutes != nil {
		if *spec.IntervalMinutes < 15 || *spec.IntervalMinutes > 43200 {
			return catalog.SnapshotPolicy{}, fmt.Errorf("%w: interval_minutes must be between 15 and 43200", catalog.ErrInvalidSpecification)
		}
		cur.IntervalMinutes = *spec.IntervalMinutes
	}
	if spec.RetentionCount != nil {
		if *spec.RetentionCount < 1 || *spec.RetentionCount > 100 {
			return catalog.SnapshotPolicy{}, fmt.Errorf("%w: retention_count must be between 1 and 100", catalog.ErrInvalidSpecification)
		}
		cur.RetentionCount = *spec.RetentionCount
	}
	if spec.RetentionDays != nil {
		if *spec.RetentionDays < 0 || *spec.RetentionDays > 3650 {
			return catalog.SnapshotPolicy{}, fmt.Errorf("%w: retention_days must be between 0 and 3650", catalog.ErrInvalidSpecification)
		}
		cur.RetentionDays = *spec.RetentionDays
	}
	if spec.Quiesce != nil {
		cur.Quiesce = *spec.Quiesce
	}
	if spec.Enabled != nil {
		cur.Enabled = *spec.Enabled
	}

	updated, err := scanSnapshotPolicy(tx.QueryRow(ctx, `UPDATE latticeve.snapshot_policies
		SET name = $3, interval_minutes = $4, retention_count = $5, retention_days = $6,
			quiesce = $7, enabled = $8,
			next_run_at = LEAST(next_run_at, clock_timestamp() + make_interval(mins => $4)),
			updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
		RETURNING `+snapshotPolicyColumns,
		policyID, projectID, cur.Name, cur.IntervalMinutes, cur.RetentionCount, cur.RetentionDays, cur.Quiesce, cur.Enabled))
	if err != nil {
		return catalog.SnapshotPolicy{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteSnapshotPolicy(ctx context.Context, projectID, policyID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.snapshot_policies WHERE id = $1 AND project_id = $2`, policyID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListDueSnapshotPolicies(ctx context.Context) ([]string, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text FROM latticeve.snapshot_policies
		WHERE enabled = true AND next_run_at <= clock_timestamp()
		ORDER BY next_run_at ASC, id
		LIMIT 25`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func formatPolicySnapshotName(policyName string, now time.Time) string {
	suffix := "-" + now.UTC().Format("20060102-150405")
	maxBase := 128 - len([]rune(suffix))
	runes := []rune(policyName)
	if len(runes) > maxBase {
		policyName = string(runes[:maxBase])
	}
	return policyName + suffix
}

func (c *Catalog) RunSnapshotPolicyNow(ctx context.Context, projectID, policyID string) (catalog.SnapshotPolicy, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
		return catalog.SnapshotPolicy{}, catalog.ErrInvalidSpecification
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.snapshot_policies WHERE id = $1 AND project_id = $2)`, policyID, projectID).Scan(&exists); err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	if !exists {
		return catalog.SnapshotPolicy{}, catalog.ErrNotFound
	}
	return c.executeSnapshotPolicy(ctx, policyID, false)
}

func (c *Catalog) ExecuteSnapshotPolicy(ctx context.Context, policyID string) (catalog.SnapshotPolicy, error) {
	return c.executeSnapshotPolicy(ctx, policyID, true)
}

func (c *Catalog) executeSnapshotPolicy(ctx context.Context, policyID string, requireDue bool) (catalog.SnapshotPolicy, error) {
	if !catalog.ValidUUID(policyID) {
		return catalog.SnapshotPolicy{}, catalog.ErrInvalidSpecification
	}
	// Hold a dedicated session advisory lock for the full snapshot execution so
	// concurrent HA scheduler ticks and manual runs can never overlap.
	lockConn, err := c.pool.Acquire(ctx)
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('snapshot_policy:' || $1))`, policyID).Scan(&locked); err != nil {
		return catalog.SnapshotPolicy{}, err
	}
	if !locked {
		if !requireDue {
			return catalog.SnapshotPolicy{}, fmt.Errorf("%w: snapshot policy is already executing", catalog.ErrConflict)
		}
		existing, err := scanSnapshotPolicy(lockConn.QueryRow(ctx, `SELECT `+snapshotPolicyColumns+`
			FROM latticeve.snapshot_policies WHERE id = $1`, policyID))
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.SnapshotPolicy{}, catalog.ErrNotFound
		}
		return existing, err
	}
	defer func() {
		_, _ = lockConn.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtext('snapshot_policy:' || $1))`, policyID)
	}()

	var policy catalog.SnapshotPolicy
	if requireDue {
		policy, err = scanSnapshotPolicy(lockConn.QueryRow(ctx, `UPDATE latticeve.snapshot_policies
			SET next_run_at = clock_timestamp() + make_interval(mins => interval_minutes), updated_at = clock_timestamp()
			WHERE id = $1 AND enabled = true AND (next_run_at IS NULL OR next_run_at <= clock_timestamp())
			RETURNING `+snapshotPolicyColumns, policyID))
		if errors.Is(err, pgx.ErrNoRows) {
			existing, getErr := scanSnapshotPolicy(lockConn.QueryRow(ctx, `SELECT `+snapshotPolicyColumns+`
				FROM latticeve.snapshot_policies WHERE id = $1`, policyID))
			if errors.Is(getErr, pgx.ErrNoRows) {
				return catalog.SnapshotPolicy{}, catalog.ErrNotFound
			}
			return existing, getErr
		}
		if err != nil {
			return catalog.SnapshotPolicy{}, err
		}
	} else {
		claimTx, err := c.pool.Begin(ctx)
		if err != nil {
			return catalog.SnapshotPolicy{}, err
		}
		defer claimTx.Rollback(context.Background())
		policy, err = scanSnapshotPolicy(claimTx.QueryRow(ctx, `SELECT `+snapshotPolicyColumns+`
			FROM latticeve.snapshot_policies WHERE id = $1 FOR UPDATE`, policyID))
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.SnapshotPolicy{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.SnapshotPolicy{}, err
		}
		if _, err := claimTx.Exec(ctx, `UPDATE latticeve.snapshot_policies
			SET next_run_at = clock_timestamp() + make_interval(mins => interval_minutes), updated_at = clock_timestamp()
			WHERE id = $1`, policy.ID); err != nil {
			return catalog.SnapshotPolicy{}, err
		}
		if err := claimTx.Commit(ctx); err != nil {
			return catalog.SnapshotPolicy{}, err
		}
	}

	snapName := formatPolicySnapshotName(policy.Name, time.Now().UTC())
	var runErr error
	if policy.TargetType == "vm" {
		_, runErr = c.CreateVMSnapshot(ctx, catalog.VMSnapshotSpec{
			ProjectID:   policy.ProjectID,
			VMID:        policy.TargetID,
			PolicyID:    policy.ID,
			Name:        snapName,
			Description: fmt.Sprintf("Scheduled snapshot from policy %s", policy.Name),
			Quiesce:     policy.Quiesce,
		})
	} else {
		_, runErr = c.CreateVolumeSnapshot(ctx, catalog.VolumeSnapshotSpec{
			ProjectID:   policy.ProjectID,
			VolumeID:    policy.TargetID,
			PolicyID:    policy.ID,
			Name:        snapName,
			Description: fmt.Sprintf("Scheduled snapshot from policy %s", policy.Name),
		})
	}

	lastErr := ""
	if runErr != nil {
		lastErr = sanitizeImportError(runErr.Error())
	}

	updated, err := scanSnapshotPolicy(c.pool.QueryRow(ctx, `UPDATE latticeve.snapshot_policies
		SET last_run_at = clock_timestamp(),
			next_run_at = clock_timestamp() + make_interval(mins => interval_minutes),
			last_error = $2,
			updated_at = clock_timestamp()
		WHERE id = $1
		RETURNING `+snapshotPolicyColumns, policy.ID, lastErr))
	if err != nil {
		return catalog.SnapshotPolicy{}, err
	}

	// Only prune older ready snapshots when the current run succeeded, so an
	// outage cannot delete the last healthy backup.
	if runErr == nil {
		_ = c.prunePolicySnapshots(ctx, updated)
	}
	return updated, runErr
}

func (c *Catalog) prunePolicySnapshots(ctx context.Context, policy catalog.SnapshotPolicy) error {
	var query string
	if policy.TargetType == "vm" {
		query = `SELECT id::text, state, created_at FROM latticeve.vm_snapshots
			WHERE project_id = $1 AND policy_id = $2 AND state = 'ready'
			ORDER BY created_at DESC, id`
	} else {
		query = `SELECT id::text, state, created_at FROM latticeve.volume_snapshots
			WHERE project_id = $1 AND policy_id = $2 AND state = 'ready'
			ORDER BY created_at DESC, id`
	}
	rows, err := c.pool.Query(ctx, query, policy.ProjectID, policy.ID)
	if err != nil {
		return err
	}
	type snapRef struct {
		id        string
		state     string
		createdAt time.Time
	}
	var refs []snapRef
	for rows.Next() {
		var r snapRef
		if err := rows.Scan(&r.id, &r.state, &r.createdAt); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	var cutoff time.Time
	if policy.RetentionDays > 0 {
		cutoff = time.Now().UTC().Add(-time.Duration(policy.RetentionDays) * 24 * time.Hour)
	}
	for idx, r := range refs {
		if r.state != "ready" {
			continue
		}
		expired := !cutoff.IsZero() && r.createdAt.Before(cutoff)
		if idx < policy.RetentionCount && !expired {
			continue
		}
		if policy.TargetType == "vm" {
			_ = c.DeleteVMSnapshot(ctx, policy.ProjectID, r.id)
		} else {
			_ = c.DeleteVolumeSnapshot(ctx, policy.ProjectID, r.id)
		}
	}
	return nil
}
