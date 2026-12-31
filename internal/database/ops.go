package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) RecordEvent(ctx context.Context, spec catalog.EventSpec) error {
	return c.recordEvent(ctx, spec, true)
}

// RecordAuditEvent persists a controller audit event without re-checking
// post-mutation principal access (which may have been revoked by the mutation itself).
func (c *Catalog) RecordAuditEvent(ctx context.Context, spec catalog.EventSpec) error {
	return c.recordEvent(ctx, spec, false)
}

func (c *Catalog) recordEvent(ctx context.Context, spec catalog.EventSpec, checkAccess bool) error {
	if strings.TrimSpace(spec.Action) == "" || strings.TrimSpace(spec.ResourceType) == "" {
		return catalog.ErrInvalidSpecification
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	level := spec.Level
	switch level {
	case "info", "warning", "error":
	case "":
		level = "info"
	default:
		return catalog.ErrInvalidSpecification
	}
	var projectID *string
	if strings.TrimSpace(spec.ProjectID) != "" {
		if !catalog.ValidUUID(spec.ProjectID) {
			return catalog.ErrInvalidSpecification
		}
		if checkAccess && strings.TrimSpace(spec.ActorSubject) != "" {
			authorized, err := c.principalCanAccessProject(ctx, spec.ActorIssuer, spec.ActorSubject, spec.ProjectID)
			if err != nil {
				return err
			}
			if !authorized {
				return catalog.ErrForbidden
			}
		}
		p := spec.ProjectID
		projectID = &p
	}
	category := strings.TrimSpace(spec.Category)
	if category == "" {
		category = "api"
	}
	_, err = c.pool.Exec(ctx, `INSERT INTO latticeve.events
		(id, project_id, actor_issuer, actor_subject, category, action, resource_type, resource_id, level, message)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, projectID, spec.ActorIssuer, spec.ActorSubject, category, spec.Action,
		spec.ResourceType, spec.ResourceID, level, spec.Message)
	return err
}

func (c *Catalog) principalCanAccessProject(ctx context.Context, issuer, subject, projectID string) (bool, error) {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return false, nil
	}
	var allowed bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.principals p
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active' AND (
			EXISTS (SELECT 1 FROM latticeve.system_role_bindings b WHERE b.principal_id = p.id)
			OR EXISTS (
				SELECT 1 FROM latticeve.account_role_bindings b
				JOIN latticeve.projects pr ON pr.account_id = b.account_id
				WHERE b.principal_id = p.id AND pr.id = $3::uuid
			)
			OR EXISTS (
				SELECT 1 FROM latticeve.project_role_bindings b
				WHERE b.principal_id = p.id AND b.project_id = $3::uuid
			)
		)
	)`, issuer, subject, projectID).Scan(&allowed)
	return allowed, err
}

func (c *Catalog) ListEvents(ctx context.Context, projectID string, limit int) ([]catalog.Event, error) {
	if limit <= 0 {
		limit = 200
	} else if limit > 500 {
		limit = 500
	}
	var (
		rows pgx.Rows
		err  error
	)
	if strings.TrimSpace(projectID) != "" {
		if !catalog.ValidUUID(projectID) {
			return nil, catalog.ErrInvalidSpecification
		}
		rows, err = c.pool.Query(ctx, `SELECT id, COALESCE(project_id::text, ''), actor_issuer, actor_subject, category, action, resource_type, resource_id, level, message, created_at
			FROM latticeve.events WHERE project_id = $1 ORDER BY created_at DESC LIMIT $2`, projectID, limit)
	} else {
		rows, err = c.pool.Query(ctx, `SELECT id, COALESCE(project_id::text, ''), actor_issuer, actor_subject, category, action, resource_type, resource_id, level, message, created_at
			FROM latticeve.events ORDER BY created_at DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.Event, 0)
	for rows.Next() {
		var item catalog.Event
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.ActorIssuer, &item.ActorSubject,
			&item.Category, &item.Action, &item.ResourceType, &item.ResourceID,
			&item.Level, &item.Message, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) ListAlerts(ctx context.Context, state string) ([]catalog.Alert, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if strings.TrimSpace(state) != "" {
		switch state {
		case "open", "acknowledged", "resolved":
		default:
			return nil, catalog.ErrInvalidSpecification
		}
		rows, err = c.pool.Query(ctx, `SELECT id, COALESCE(zone_id::text, ''), severity, category, title, message, resource_type, resource_id, state, acknowledged_by, created_at, updated_at
			FROM latticeve.alerts WHERE state = $1 ORDER BY created_at DESC LIMIT 500`, state)
	} else {
		rows, err = c.pool.Query(ctx, `SELECT id, COALESCE(zone_id::text, ''), severity, category, title, message, resource_type, resource_id, state, acknowledged_by, created_at, updated_at
			FROM latticeve.alerts ORDER BY created_at DESC LIMIT 500`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.Alert, 0)
	for rows.Next() {
		var item catalog.Alert
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.Severity, &item.Category, &item.Title,
			&item.Message, &item.ResourceType, &item.ResourceID, &item.State,
			&item.AcknowledgedBy, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func normalizeAlertSpec(spec catalog.AlertSpec) (string, string, *string, error) {
	title := strings.TrimSpace(spec.Title)
	category := strings.TrimSpace(spec.Category)
	if title == "" || category == "" {
		return "", "", nil, catalog.ErrInvalidSpecification
	}
	switch spec.Severity {
	case "info", "warning", "critical":
	default:
		return "", "", nil, catalog.ErrInvalidSpecification
	}
	var zoneID *string
	if strings.TrimSpace(spec.ZoneID) != "" {
		if !catalog.ValidUUID(spec.ZoneID) {
			return "", "", nil, catalog.ErrInvalidSpecification
		}
		z := spec.ZoneID
		zoneID = &z
	}
	return title, category, zoneID, nil
}

func insertAlert(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, spec catalog.AlertSpec, title, category string, zoneID *string) (catalog.Alert, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Alert{}, err
	}
	var item catalog.Alert
	err = q.QueryRow(ctx, `INSERT INTO latticeve.alerts
		(id, zone_id, severity, category, title, message, resource_type, resource_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, COALESCE(zone_id::text, ''), severity, category, title, message, resource_type, resource_id, state, acknowledged_by, created_at, updated_at`,
		id, zoneID, spec.Severity, category, title, spec.Message, spec.ResourceType, spec.ResourceID).
		Scan(&item.ID, &item.ZoneID, &item.Severity, &item.Category, &item.Title,
			&item.Message, &item.ResourceType, &item.ResourceID, &item.State,
			&item.AcknowledgedBy, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return catalog.Alert{}, catalog.ErrNotFound
		}
		return catalog.Alert{}, err
	}
	return item, nil
}

func (c *Catalog) CreateAlert(ctx context.Context, spec catalog.AlertSpec) (catalog.Alert, error) {
	title, category, zoneID, err := normalizeAlertSpec(spec)
	if err != nil {
		return catalog.Alert{}, err
	}
	item, err := insertAlert(ctx, c.pool, spec, title, category, zoneID)
	if err != nil {
		return catalog.Alert{}, err
	}
	if c.onAlert != nil {
		c.onAlert(item)
	}
	return item, nil
}

func (c *Catalog) UpdateAlertState(ctx context.Context, alertID, state, actor string) (catalog.Alert, error) {
	if !catalog.ValidUUID(alertID) {
		return catalog.Alert{}, catalog.ErrInvalidSpecification
	}
	switch state {
	case "open", "acknowledged", "resolved":
	default:
		return catalog.Alert{}, catalog.ErrInvalidSpecification
	}
	var item catalog.Alert
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.alerts
		SET state = $2,
			acknowledged_by = CASE WHEN $2 IN ('acknowledged', 'resolved') THEN $3 ELSE acknowledged_by END,
			updated_at = now()
		WHERE id = $1
		RETURNING id, COALESCE(zone_id::text, ''), severity, category, title, message, resource_type, resource_id, state, acknowledged_by, created_at, updated_at`,
		alertID, state, actor).
		Scan(&item.ID, &item.ZoneID, &item.Severity, &item.Category, &item.Title,
			&item.Message, &item.ResourceType, &item.ResourceID, &item.State,
			&item.AcknowledgedBy, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Alert{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Alert{}, err
	}
	return item, nil
}

const maxActiveAPIKeysPerPrincipal = 25

func (c *Catalog) requireProvisionedActivePrincipal(ctx context.Context, issuer, subject string) (bool, error) {
	var active bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.principals
		WHERE issuer = $1 AND subject = $2 AND state = 'active'
	)`, issuer, subject).Scan(&active)
	return active, err
}

func (c *Catalog) ListAPIKeys(ctx context.Context, issuer, subject string) ([]catalog.APIKey, error) {
	active, err := c.requireProvisionedActivePrincipal(ctx, issuer, subject)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, catalog.ErrForbidden
	}
	rows, err := c.pool.Query(ctx, `SELECT id, name, key_prefix, issuer, subject, principal_type, state, expires_at, last_used_at, created_at
		FROM latticeve.api_keys WHERE issuer = $1 AND subject = $2 ORDER BY created_at DESC`,
		issuer, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.APIKey, 0)
	for rows.Next() {
		var item catalog.APIKey
		if err := rows.Scan(&item.ID, &item.Name, &item.KeyPrefix, &item.Issuer, &item.Subject,
			&item.PrincipalType, &item.State, &item.ExpiresAt, &item.LastUsedAt, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateAPIKey(ctx context.Context, principal catalog.Principal, spec catalog.APIKeySpec) (catalog.APIKey, string, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" || len(name) > 128 || principal.Issuer == "" || principal.Subject == "" {
		return catalog.APIKey{}, "", catalog.ErrInvalidSpecification
	}
	if spec.ExpiresInDays < 0 || spec.ExpiresInDays > 3650 {
		return catalog.APIKey{}, "", catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.APIKey{}, "", err
	}
	defer tx.Rollback(context.Background())
	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.principals WHERE issuer = $1 AND subject = $2 FOR UPDATE`,
		principal.Issuer, principal.Subject).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "active") {
		return catalog.APIKey{}, "", catalog.ErrForbidden
	}
	if err != nil {
		return catalog.APIKey{}, "", err
	}
	var activeCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.api_keys
		WHERE issuer = $1 AND subject = $2 AND state = 'active' AND (expires_at IS NULL OR expires_at > now())`,
		principal.Issuer, principal.Subject).Scan(&activeCount); err != nil {
		return catalog.APIKey{}, "", err
	}
	if activeCount >= maxActiveAPIKeysPerPrincipal {
		return catalog.APIKey{}, "", catalog.ErrQuotaExceeded
	}
	var expiresAt *time.Time
	if spec.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(spec.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return catalog.APIKey{}, "", err
	}
	prefix := "lve_ak_" + hex.EncodeToString(raw[:4])
	secret := prefix + "_" + base64.RawURLEncoding.EncodeToString(raw[4:])
	sum := sha256.Sum256([]byte(secret))
	id, err := newUUID()
	if err != nil {
		return catalog.APIKey{}, "", err
	}
	pType := principal.Type
	if pType != "user" && pType != "service" {
		pType = "service"
	}
	var item catalog.APIKey
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.api_keys
		(id, name, key_prefix, secret_hash, issuer, subject, principal_type, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, name, key_prefix, issuer, subject, principal_type, state, expires_at, last_used_at, created_at`,
		id, name, prefix, sum[:], principal.Issuer, principal.Subject, pType, expiresAt).
		Scan(&item.ID, &item.Name, &item.KeyPrefix, &item.Issuer, &item.Subject,
			&item.PrincipalType, &item.State, &item.ExpiresAt, &item.LastUsedAt, &item.CreatedAt)
	if err != nil {
		return catalog.APIKey{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.APIKey{}, "", err
	}
	return item, secret, nil
}

func (c *Catalog) RevokeAPIKey(ctx context.Context, issuer, subject, keyID string) error {
	if !catalog.ValidUUID(keyID) {
		return catalog.ErrInvalidSpecification
	}
	active, err := c.requireProvisionedActivePrincipal(ctx, issuer, subject)
	if err != nil {
		return err
	}
	if !active {
		return catalog.ErrForbidden
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.api_keys SET state = 'revoked'
		WHERE id = $1 AND issuer = $2 AND subject = $3 AND state = 'active'`,
		keyID, issuer, subject)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) PrincipalActive(ctx context.Context, issuer, subject string) (bool, error) {
	var active bool
	err := c.pool.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT 1 FROM latticeve.principals
		WHERE issuer = $1 AND subject = $2 AND state <> 'active'
	)`, issuer, subject).Scan(&active)
	return active, err
}

func (c *Catalog) AuthenticateAPIKey(ctx context.Context, rawKey string) (catalog.Principal, error) {
	if !strings.HasPrefix(rawKey, "lve_ak_") {
		return catalog.Principal{}, catalog.ErrNotFound
	}
	sum := sha256.Sum256([]byte(rawKey))
	var p catalog.Principal
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.api_keys
		SET last_used_at = now()
		WHERE secret_hash = $1 AND state = 'active' AND (expires_at IS NULL OR expires_at > now())
			AND EXISTS (
				SELECT 1 FROM latticeve.principals p
				WHERE p.issuer = api_keys.issuer AND p.subject = api_keys.subject AND p.state = 'active'
			)
		RETURNING issuer, subject, principal_type`, sum[:]).
		Scan(&p.Issuer, &p.Subject, &p.Type)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Principal{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Principal{}, err
	}
	return p, nil
}
