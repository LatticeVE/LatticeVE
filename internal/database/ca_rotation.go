package database

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/catalog"
)

// SyncActiveHostAgentCA ensures the controller's currently presented CA is
// recorded as the active entry in installation_ca_certificates.
func SyncActiveHostAgentCA(ctx context.Context, pool *pgxpool.Pool, certPEM, fingerprint []byte, notAfter time.Time) error {
	if len(fingerprint) == 0 {
		return nil
	}
	if len(fingerprint) != sha256.Size || len(certPEM) == 0 {
		return errors.New("invalid active host-agent CA certificate")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var pinned []byte
	err = tx.QueryRow(ctx, `SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true FOR UPDATE`).Scan(&pinned)
	if err != nil {
		return err
	}
	if len(pinned) != sha256.Size || subtle.ConstantTimeCompare(pinned, fingerprint) != 1 {
		return errors.New("active host-agent CA does not match installation_identity")
	}

	var activeFP []byte
	err = tx.QueryRow(ctx, `SELECT fingerprint FROM latticeve.installation_ca_certificates WHERE state = 'active' FOR UPDATE`).Scan(&activeFP)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.installation_ca_certificates (fingerprint, certificate_pem, state, not_after)
			VALUES ($1, $2, 'active', $3)
			ON CONFLICT (fingerprint) DO UPDATE SET state = 'active', certificate_pem = EXCLUDED.certificate_pem, not_after = EXCLUDED.not_after, updated_at = clock_timestamp()`,
			fingerprint, string(certPEM), notAfter); err != nil {
			return err
		}
	case err != nil:
		return err
	case subtle.ConstantTimeCompare(activeFP, fingerprint) != 1:
		return errors.New("another host-agent CA is currently active in installation_ca_certificates")
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ListAgentCAs(ctx context.Context) ([]catalog.AgentCARecord, error) {
	rows, err := c.pool.Query(ctx, `SELECT encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at
		FROM latticeve.installation_ca_certificates
		ORDER BY (state = 'active') DESC, created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.AgentCARecord, 0)
	for rows.Next() {
		var rec catalog.AgentCARecord
		if err := rows.Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, rec)
	}
	return items, rows.Err()
}

func (c *Catalog) StageAgentCA(ctx context.Context, certPEM, fingerprint []byte, notAfter time.Time) (catalog.AgentCARecord, error) {
	if len(fingerprint) != sha256.Size || len(certPEM) == 0 || len(certPEM) > 32768 || !notAfter.After(time.Now()) {
		return catalog.AgentCARecord{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	defer tx.Rollback(context.Background())

	var rec catalog.AgentCARecord
	err = tx.QueryRow(ctx, `SELECT encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at
		FROM latticeve.installation_ca_certificates WHERE fingerprint = $1 FOR UPDATE`, fingerprint).
		Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt)
	if err == nil {
		if rec.State != "staged" {
			return catalog.AgentCARecord{}, catalog.ErrConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.AgentCARecord{}, err
		}
		return rec, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return catalog.AgentCARecord{}, err
	}

	err = tx.QueryRow(ctx, `INSERT INTO latticeve.installation_ca_certificates (fingerprint, certificate_pem, state, not_after)
		VALUES ($1, $2, 'staged', $3)
		RETURNING encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at`,
		fingerprint, string(certPEM), notAfter).
		Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return catalog.AgentCARecord{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AgentCARecord{}, err
	}
	return rec, nil
}

func (c *Catalog) PromoteAgentCA(ctx context.Context, fingerprint []byte) (catalog.AgentCARecord, error) {
	if len(fingerprint) != sha256.Size {
		return catalog.AgentCARecord{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := tx.Exec(ctx, `SELECT cluster_id FROM latticeve.installation_identity WHERE singleton = true FOR UPDATE`); err != nil {
		return catalog.AgentCARecord{}, err
	}
	var currentState string
	var notAfter time.Time
	err = tx.QueryRow(ctx, `SELECT state, not_after FROM latticeve.installation_ca_certificates WHERE fingerprint = $1 FOR UPDATE`, fingerprint).
		Scan(&currentState, &notAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.AgentCARecord{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	if currentState != "staged" || !notAfter.After(time.Now()) {
		return catalog.AgentCARecord{}, catalog.ErrInvalidState
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.installation_ca_certificates SET state = 'retiring', updated_at = clock_timestamp() WHERE state = 'active'`); err != nil {
		return catalog.AgentCARecord{}, err
	}
	var rec catalog.AgentCARecord
	err = tx.QueryRow(ctx, `UPDATE latticeve.installation_ca_certificates
		SET state = 'active', updated_at = clock_timestamp()
		WHERE fingerprint = $1
		RETURNING encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at`, fingerprint).
		Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.installation_identity SET host_agent_ca_fingerprint = $1 WHERE singleton = true`, fingerprint); err != nil {
		return catalog.AgentCARecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AgentCARecord{}, err
	}
	return rec, nil
}

func (c *Catalog) RetireAgentCA(ctx context.Context, fingerprint []byte) (catalog.AgentCARecord, error) {
	if len(fingerprint) != sha256.Size {
		return catalog.AgentCARecord{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	defer tx.Rollback(context.Background())

	var pinned []byte
	pinnedErr := tx.QueryRow(ctx, `SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true FOR SHARE`).Scan(&pinned)
	if pinnedErr != nil && !errors.Is(pinnedErr, pgx.ErrNoRows) {
		return catalog.AgentCARecord{}, pinnedErr
	}

	var rec catalog.AgentCARecord
	err = tx.QueryRow(ctx, `SELECT encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at
		FROM latticeve.installation_ca_certificates WHERE fingerprint = $1 FOR UPDATE`, fingerprint).
		Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.AgentCARecord{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.AgentCARecord{}, err
	}
	if rec.State == "active" {
		return catalog.AgentCARecord{}, catalog.ErrConflict
	}
	if rec.State == "retiring" {
		var activeCount int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.installation_ca_certificates WHERE state = 'active'`).Scan(&activeCount); err != nil {
			return catalog.AgentCARecord{}, err
		}
		if activeCount != 1 || errors.Is(pinnedErr, pgx.ErrNoRows) {
			return catalog.AgentCARecord{}, catalog.ErrConflict
		}
		if len(pinned) == sha256.Size && subtle.ConstantTimeCompare(pinned, fingerprint) == 1 {
			return catalog.AgentCARecord{}, catalog.ErrConflict
		}
	}
	if rec.State != "retired" {
		err = tx.QueryRow(ctx, `UPDATE latticeve.installation_ca_certificates
			SET state = 'retired', updated_at = clock_timestamp()
			WHERE fingerprint = $1
			RETURNING encode(fingerprint, 'hex'), certificate_pem, state, not_after, created_at, updated_at`, fingerprint).
			Scan(&rec.Fingerprint, &rec.CertificatePEM, &rec.State, &rec.NotAfter, &rec.CreatedAt, &rec.UpdatedAt)
		if err != nil {
			return catalog.AgentCARecord{}, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_agent_certificates
		SET revoked_at = clock_timestamp()
		WHERE (issuer_ca_fingerprint = $1 OR issuer_ca_fingerprint IS NULL) AND revoked_at IS NULL`, fingerprint); err != nil {
		return catalog.AgentCARecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AgentCARecord{}, err
	}
	return rec, nil
}

func (c *Catalog) TrustedAgentCABundle(ctx context.Context) (catalog.AgentCABundle, error) {
	rows, err := c.pool.Query(ctx, `SELECT encode(fingerprint, 'hex'), certificate_pem, state
		FROM latticeve.installation_ca_certificates
		WHERE state IN ('active', 'staged', 'retiring')
		ORDER BY (state = 'active') DESC, created_at ASC`)
	if err != nil {
		return catalog.AgentCABundle{}, err
	}
	defer rows.Close()

	var bundle catalog.AgentCABundle
	var pems []string
	for rows.Next() {
		var fp, pemText, state string
		if err := rows.Scan(&fp, &pemText, &state); err != nil {
			return catalog.AgentCABundle{}, err
		}
		if state == "active" {
			bundle.ActiveFingerprint = fp
		}
		pems = append(pems, strings.TrimSpace(pemText))
	}
	if err := rows.Err(); err != nil {
		return catalog.AgentCABundle{}, err
	}
	if bundle.ActiveFingerprint == "" {
		var pinned []byte
		if err := c.pool.QueryRow(ctx, `SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true`).Scan(&pinned); err == nil && len(pinned) == sha256.Size {
			bundle.ActiveFingerprint = hex.EncodeToString(pinned)
		}
	}
	if len(pems) > 0 {
		bundle.BundlePEM = strings.Join(pems, "\n") + "\n"
	}
	return bundle, nil
}
