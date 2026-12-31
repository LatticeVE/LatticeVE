package database

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/netguard"
)

const alertWebhookColumns = `id::text, name, url, secret_ciphertext IS NOT NULL, min_severity, categories, enabled,
	last_status_code, last_error, last_delivered_at, created_at, updated_at`

func scanAlertWebhook(row interface{ Scan(...any) error }) (catalog.AlertWebhook, error) {
	var w catalog.AlertWebhook
	err := row.Scan(&w.ID, &w.Name, &w.URL, &w.HasSecret, &w.MinSeverity, &w.Categories,
		&w.Enabled, &w.LastStatusCode, &w.LastError, &w.LastDeliveredAt, &w.CreatedAt, &w.UpdatedAt)
	if w.Categories == nil {
		w.Categories = []string{}
	}
	return w, err
}

func validateWebhookURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 8 || len(raw) > 2048 {
		return "", catalog.ErrInvalidSpecification
	}
	opts := netguard.Options{
		AllowPrivate:   netguard.AllowPrivateWebhooks(),
		AllowHTTP:      false,
		AllowRedirects: false,
	}
	if _, err := netguard.ValidateURL(raw, opts); err != nil {
		return "", catalog.ErrInvalidSpecification
	}
	return raw, nil
}

func normalizeWebhookCategories(cats []string) []string {
	if len(cats) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(cats))
	out := make([]string, 0, len(cats))
	for _, c := range cats {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || len(c) > 64 || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func (c *Catalog) ListAlertWebhooks(ctx context.Context) ([]catalog.AlertWebhook, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+alertWebhookColumns+` FROM latticeve.alert_webhooks ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.AlertWebhook, 0)
	for rows.Next() {
		item, err := scanAlertWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateAlertWebhook(ctx context.Context, spec catalog.AlertWebhookSpec) (catalog.AlertWebhook, error) {
	name := strings.TrimSpace(spec.Name)
	webhookURL, err := validateWebhookURL(spec.URL)
	if err != nil || name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsAny(name, "\r\n\x00") {
		return catalog.AlertWebhook{}, catalog.ErrInvalidSpecification
	}
	minSev := strings.ToLower(strings.TrimSpace(spec.MinSeverity))
	if minSev == "" {
		minSev = "warning"
	}
	if minSev != "info" && minSev != "warning" && minSev != "critical" {
		return catalog.AlertWebhook{}, catalog.ErrInvalidSpecification
	}
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	cats := normalizeWebhookCategories(spec.Categories)

	id, err := newUUID()
	if err != nil {
		return catalog.AlertWebhook{}, err
	}
	var secretEnc []byte
	if strings.TrimSpace(spec.Secret) != "" {
		secretEnc, err = encryptScopedBlob("alert_webhook", "alert_webhooks:secret:"+id, spec.Secret)
		if err != nil {
			return catalog.AlertWebhook{}, err
		}
	}
	item, err := scanAlertWebhook(c.pool.QueryRow(ctx, `INSERT INTO latticeve.alert_webhooks
		(id, name, url, secret_ciphertext, min_severity, categories, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING `+alertWebhookColumns,
		id, name, webhookURL, secretEnc, minSev, cats, enabled))
	if err != nil {
		return catalog.AlertWebhook{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) UpdateAlertWebhook(ctx context.Context, id string, spec catalog.AlertWebhookUpdateSpec) (catalog.AlertWebhook, error) {
	if !catalog.ValidUUID(id) {
		return catalog.AlertWebhook{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.AlertWebhook{}, err
	}
	defer tx.Rollback(context.Background())

	var cur catalog.AlertWebhook
	var curSecret []byte
	err = tx.QueryRow(ctx, `SELECT id::text, name, url, secret_ciphertext, min_severity, categories, enabled,
			last_status_code, last_error, last_delivered_at, created_at, updated_at
		FROM latticeve.alert_webhooks WHERE id = $1 FOR UPDATE`, id).
		Scan(&cur.ID, &cur.Name, &cur.URL, &curSecret, &cur.MinSeverity, &cur.Categories,
			&cur.Enabled, &cur.LastStatusCode, &cur.LastError, &cur.LastDeliveredAt, &cur.CreatedAt, &cur.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.AlertWebhook{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.AlertWebhook{}, err
	}

	if spec.Name != nil {
		n := strings.TrimSpace(*spec.Name)
		if n == "" || len([]rune(n)) > 128 || !utf8.ValidString(n) || strings.ContainsAny(n, "\r\n\x00") {
			return catalog.AlertWebhook{}, catalog.ErrInvalidSpecification
		}
		cur.Name = n
	}
	if spec.URL != nil {
		u, uErr := validateWebhookURL(*spec.URL)
		if uErr != nil {
			return catalog.AlertWebhook{}, uErr
		}
		cur.URL = u
	}
	if spec.MinSeverity != nil {
		sev := strings.ToLower(strings.TrimSpace(*spec.MinSeverity))
		if sev != "info" && sev != "warning" && sev != "critical" {
			return catalog.AlertWebhook{}, catalog.ErrInvalidSpecification
		}
		cur.MinSeverity = sev
	}
	if spec.Categories != nil {
		cur.Categories = normalizeWebhookCategories(spec.Categories)
	}
	if spec.Enabled != nil {
		cur.Enabled = *spec.Enabled
	}
	if spec.Secret != nil {
		if strings.TrimSpace(*spec.Secret) == "" {
			curSecret = nil
		} else {
			curSecret, err = encryptScopedBlob("alert_webhook", "alert_webhooks:secret:"+id, *spec.Secret)
			if err != nil {
				return catalog.AlertWebhook{}, err
			}
		}
	}

	updated, err := scanAlertWebhook(tx.QueryRow(ctx, `UPDATE latticeve.alert_webhooks
		SET name = $2, url = $3, secret_ciphertext = $4, min_severity = $5, categories = $6, enabled = $7, updated_at = clock_timestamp()
		WHERE id = $1
		RETURNING `+alertWebhookColumns,
		id, cur.Name, cur.URL, curSecret, cur.MinSeverity, cur.Categories, cur.Enabled))
	if err != nil {
		return catalog.AlertWebhook{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AlertWebhook{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteAlertWebhook(ctx context.Context, id string) error {
	if !catalog.ValidUUID(id) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.alert_webhooks WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) LoadEnabledAlertWebhooks(ctx context.Context) ([]catalog.AlertWebhookDeliveryConfig, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, url, secret_ciphertext, min_severity, categories, enabled,
			last_status_code, last_error, last_delivered_at, created_at, updated_at
		FROM latticeve.alert_webhooks WHERE enabled = true ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.AlertWebhookDeliveryConfig, 0)
	for rows.Next() {
		var cfg catalog.AlertWebhookDeliveryConfig
		var secretBlob []byte
		if err := rows.Scan(&cfg.ID, &cfg.Name, &cfg.URL, &secretBlob, &cfg.MinSeverity, &cfg.Categories,
			&cfg.Enabled, &cfg.LastStatusCode, &cfg.LastError, &cfg.LastDeliveredAt, &cfg.CreatedAt, &cfg.UpdatedAt); err != nil {
			return nil, err
		}
		if cfg.Categories == nil {
			cfg.Categories = []string{}
		}
		cfg.HasSecret = len(secretBlob) > 0
		if len(secretBlob) > 0 {
			plain, dErr := decryptScopedBlob("alert_webhook", "alert_webhooks:secret:"+cfg.ID, secretBlob)
			if dErr != nil {
				return nil, dErr
			}
			cfg.Secret = plain
		}
		out = append(out, cfg)
	}
	return out, rows.Err()
}

func (c *Catalog) RecordAlertWebhookDelivery(ctx context.Context, id string, statusCode int, errMsg string) error {
	if !catalog.ValidUUID(id) {
		return catalog.ErrInvalidSpecification
	}
	var codePtr *int
	if statusCode > 0 {
		codePtr = &statusCode
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.alert_webhooks
		SET last_status_code = $2, last_error = $3, last_delivered_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1`, id, codePtr, sanitizeImportError(errMsg))
	return err
}

func alertSeverityRank(sev string) int {
	switch sev {
	case "critical":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func (c *Catalog) EnsureOpenAlert(ctx context.Context, spec catalog.AlertSpec) (catalog.Alert, bool, error) {
	title, category, zoneID, err := normalizeAlertSpec(spec)
	if err != nil {
		return catalog.Alert{}, false, err
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Alert{}, false, err
	}
	defer tx.Rollback(context.Background())

	// Serialize check-and-create for the same alert key so concurrent
	// evaluators cannot both insert an open alert.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
		category+"\n"+spec.ResourceType, spec.ResourceID); err != nil {
		return catalog.Alert{}, false, err
	}
	var existing catalog.Alert
	err = tx.QueryRow(ctx, `SELECT id, COALESCE(zone_id::text, ''), severity, category, title, message,
			resource_type, resource_id, state, acknowledged_by, created_at, updated_at
		FROM latticeve.alerts
		WHERE category = $1 AND resource_type = $2 AND resource_id = $3 AND state = 'open'
		LIMIT 1`, category, spec.ResourceType, spec.ResourceID).
		Scan(&existing.ID, &existing.ZoneID, &existing.Severity, &existing.Category, &existing.Title,
			&existing.Message, &existing.ResourceType, &existing.ResourceID, &existing.State,
			&existing.AcknowledgedBy, &existing.CreatedAt, &existing.UpdatedAt)
	if err == nil {
		if existing.Severity == spec.Severity && existing.Title == title && existing.Message == spec.Message {
			if err := tx.Commit(ctx); err != nil {
				return catalog.Alert{}, false, err
			}
			return existing, false, nil
		}
		var updated catalog.Alert
		err = tx.QueryRow(ctx, `UPDATE latticeve.alerts
			SET severity = $2, title = $3, message = $4, updated_at = clock_timestamp()
			WHERE id = $1
			RETURNING id, COALESCE(zone_id::text, ''), severity, category, title, message,
				resource_type, resource_id, state, acknowledged_by, created_at, updated_at`,
			existing.ID, spec.Severity, title, spec.Message).
			Scan(&updated.ID, &updated.ZoneID, &updated.Severity, &updated.Category, &updated.Title,
				&updated.Message, &updated.ResourceType, &updated.ResourceID, &updated.State,
				&updated.AcknowledgedBy, &updated.CreatedAt, &updated.UpdatedAt)
		if err != nil {
			return catalog.Alert{}, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Alert{}, false, err
		}
		escalated := alertSeverityRank(updated.Severity) > alertSeverityRank(existing.Severity)
		if escalated && c.onAlert != nil {
			c.onAlert(updated)
		}
		return updated, escalated, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return catalog.Alert{}, false, err
	}

	created, err := insertAlert(ctx, tx, spec, title, category, zoneID)
	if err != nil {
		return catalog.Alert{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Alert{}, false, err
	}
	if c.onAlert != nil {
		c.onAlert(created)
	}
	return created, true, nil
}

func (c *Catalog) ResolveAlertsByKey(ctx context.Context, category, resourceType, resourceID string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.alerts
		SET state = 'resolved', updated_at = clock_timestamp()
		WHERE category = $1 AND resource_type = $2 AND resource_id = $3 AND state = 'open'`,
		category, resourceType, resourceID)
	return err
}

type UnreachableHostInfo struct {
	ID     string
	Name   string
	ZoneID string
}

func (c *Catalog) ListUnreachableHostsForAlerts(ctx context.Context) ([]UnreachableHostInfo, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, zone_id::text
		FROM latticeve.hosts WHERE state = 'unreachable'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnreachableHostInfo
	for rows.Next() {
		var h UnreachableHostInfo
		if err := rows.Scan(&h.ID, &h.Name, &h.ZoneID); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

type QuotaPressureInfo struct {
	ProjectID   string
	ProjectName string
	Resource    string
	Used        int64
	Limit       int64
}

func (c *Catalog) ListQuotaPressureForAlerts(ctx context.Context) ([]QuotaPressureInfo, error) {
	rows, err := c.pool.Query(ctx, `WITH usage AS (
		SELECT p.id AS project_id, p.name AS project_name,
			(SELECT count(*) FROM latticeve.virtual_machines vm WHERE vm.project_id = p.id AND vm.state <> 'deleted') AS instances,
			(SELECT coalesce(sum(vm.cpus), 0) FROM latticeve.virtual_machines vm WHERE vm.project_id = p.id AND vm.state <> 'deleted') AS vcpus,
			(SELECT coalesce(sum(vm.memory_bytes), 0) FROM latticeve.virtual_machines vm WHERE vm.project_id = p.id AND vm.state <> 'deleted') AS memory_bytes,
			(SELECT coalesce(sum(vm.root_disk_bytes), 0) FROM latticeve.virtual_machines vm WHERE vm.project_id = p.id AND vm.state <> 'deleted')
				+ (SELECT coalesce(sum(GREATEST(v.size_bytes, v.pending_size_bytes)), 0) FROM latticeve.volumes v WHERE v.project_id = p.id AND v.state <> 'deleted') AS storage_bytes
		FROM latticeve.projects p
		WHERE p.state = 'enabled'
	)
	SELECT u.project_id::text, u.project_name, q.resource,
		CASE q.resource
			WHEN 'instances' THEN u.instances
			WHEN 'vcpus' THEN u.vcpus
			WHEN 'memory_bytes' THEN u.memory_bytes
			WHEN 'storage_bytes' THEN u.storage_bytes
			ELSE 0
		END AS used,
		q.hard_limit
	FROM usage u
	JOIN latticeve.project_quotas q ON q.project_id = u.project_id
	WHERE q.hard_limit > 0
		AND q.resource IN ('instances', 'vcpus', 'memory_bytes', 'storage_bytes')
		AND (
			CASE q.resource
				WHEN 'instances' THEN u.instances
				WHEN 'vcpus' THEN u.vcpus
				WHEN 'memory_bytes' THEN u.memory_bytes
				WHEN 'storage_bytes' THEN u.storage_bytes
				ELSE 0
			END * 100 >= q.hard_limit * 85
		)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuotaPressureInfo
	for rows.Next() {
		var item QuotaPressureInfo
		if err := rows.Scan(&item.ProjectID, &item.ProjectName, &item.Resource, &item.Used, &item.Limit); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

type DegradedK3sInfo struct {
	ID        string
	Name      string
	LastError string
}

func (c *Catalog) ListDegradedK3sClustersForAlerts(ctx context.Context) ([]DegradedK3sInfo, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, last_error
		FROM latticeve.k3s_clusters WHERE state IN ('degraded', 'error')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DegradedK3sInfo
	for rows.Next() {
		var item DegradedK3sInfo
		if err := rows.Scan(&item.ID, &item.Name, &item.LastError); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) ListOpenAlertResourceIDs(ctx context.Context, category, resourceType string) ([]string, error) {
	rows, err := c.pool.Query(ctx, `SELECT DISTINCT resource_id FROM latticeve.alerts
		WHERE category = $1 AND resource_type = $2 AND state = 'open'`, category, resourceType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (c *Catalog) CollectMetricsSnapshot(ctx context.Context) (catalog.MetricsSnapshot, error) {
	snap := catalog.MetricsSnapshot{
		JobsByStatus:       make(map[string]int),
		AlertsOpenBySev:    make(map[string]int),
		HostsByState:       make(map[string]int),
		OVNNetworksByState: make(map[string]int),
		OVNLBsByState:      make(map[string]int),
		OVNSGsByState:      make(map[string]int),
		OVNPortsByState:    make(map[string]int),
		VMsByRuntimeState:  make(map[string]int),
		K3sByState:         make(map[string]int),
	}

	if err := c.scanGroupCounts(ctx, `SELECT status, count(*) FROM latticeve.jobs GROUP BY status`, snap.JobsByStatus); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT severity, count(*) FROM latticeve.alerts WHERE state = 'open' GROUP BY severity`, snap.AlertsOpenBySev); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.hosts GROUP BY state`, snap.HostsByState); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.networks GROUP BY state`, snap.OVNNetworksByState); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.load_balancers GROUP BY state`, snap.OVNLBsByState); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.security_groups GROUP BY state`, snap.OVNSGsByState); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.network_ports GROUP BY state`, snap.OVNPortsByState); err != nil {
		return snap, err
	}
	if err := c.scanGroupCounts(ctx, `SELECT state, count(*) FROM latticeve.k3s_clusters WHERE state <> 'deleted' GROUP BY state`, snap.K3sByState); err != nil {
		return snap, err
	}

	// VMs by runtime + state.
	vmRows, err := c.pool.Query(ctx, `SELECT runtime, state, count(*) FROM latticeve.virtual_machines WHERE state <> 'deleted' GROUP BY runtime, state`)
	if err != nil {
		return snap, err
	}
	for vmRows.Next() {
		var rt, st string
		var cnt int
		if err := vmRows.Scan(&rt, &st, &cnt); err != nil {
			vmRows.Close()
			return snap, err
		}
		snap.VMsByRuntimeState[rt+"\x00"+st] = cnt
	}
	if err := vmRows.Err(); err != nil {
		vmRows.Close()
		return snap, err
	}
	vmRows.Close()

	// Host samples.
	hRows, err := c.pool.Query(ctx, `SELECT name, zone_id::text, state, cpus, memory_bytes,
		cpu_percent, memory_used_bytes, load_1m,
		COALESCE(EXTRACT(EPOCH FROM (clock_timestamp() - last_heartbeat_at)), -1)::double precision
		FROM latticeve.hosts`)
	if err != nil {
		return snap, err
	}
	for hRows.Next() {
		var hs catalog.HostMetricSample
		if err := hRows.Scan(&hs.Name, &hs.ZoneID, &hs.State, &hs.CPUs, &hs.MemoryBytes, &hs.CPUPercent, &hs.MemoryUsedBytes, &hs.Load1m, &hs.HeartbeatAgeSeconds); err != nil {
			hRows.Close()
			return snap, err
		}
		snap.HostSamples = append(snap.HostSamples, hs)
	}
	if err := hRows.Err(); err != nil {
		hRows.Close()
		return snap, err
	}
	hRows.Close()

	// Storage pool samples.
	pRows, err := c.pool.Query(ctx, `SELECT name, zone_id::text, state, capacity_bytes, reserved_bytes FROM latticeve.storage_pools`)
	if err != nil {
		return snap, err
	}
	for pRows.Next() {
		var ps catalog.StoragePoolMetricSample
		if err := pRows.Scan(&ps.Name, &ps.ZoneID, &ps.State, &ps.CapacityBytes, &ps.ReservedBytes); err != nil {
			pRows.Close()
			return snap, err
		}
		snap.StoragePools = append(snap.StoragePools, ps)
	}
	if err := pRows.Err(); err != nil {
		pRows.Close()
		return snap, err
	}
	pRows.Close()

	// Latest VM metrics for running VMs.
	mRows, err := c.pool.Query(ctx, `SELECT m.vm_id::text, vm.name, vm.project_id::text,
			m.cpu_percent, m.memory_used_bytes
		FROM latticeve.vm_metrics m
		JOIN latticeve.virtual_machines vm ON vm.id = m.vm_id
		WHERE vm.state = 'running'
		ORDER BY m.observed_at DESC, m.vm_id`)
	if err != nil {
		return snap, err
	}
	for mRows.Next() {
		var vs catalog.VMMetricSample
		if err := mRows.Scan(&vs.ID, &vs.Name, &vs.ProjectID, &vs.CPUPercent, &vs.MemoryUsedBytes); err != nil {
			mRows.Close()
			return snap, err
		}
		snap.VMSamples = append(snap.VMSamples, vs)
	}
	if err := mRows.Err(); err != nil {
		mRows.Close()
		return snap, err
	}
	mRows.Close()

	return snap, nil
}

func (c *Catalog) scanGroupCounts(ctx context.Context, query string, dst map[string]int) error {
	rows, err := c.pool.Query(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var cnt int
		if err := rows.Scan(&k, &cnt); err != nil {
			return err
		}
		dst[k] = cnt
	}
	return rows.Err()
}
