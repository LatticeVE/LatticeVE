package database

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) LocalAccessStatus(ctx context.Context) (authn.LocalAccessStatus, error) {
	return localAccessStatus(ctx, c.pool)
}

func localAccessStatus(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (authn.LocalAccessStatus, error) {
	var status authn.LocalAccessStatus
	err := q.QueryRow(ctx, `SELECT
		l.local_principal_id IS NULL AND NOT EXISTS (
			SELECT 1 FROM latticeve.system_role_bindings WHERE role = 'system_admin'
		),
		EXISTS (
			SELECT 1 FROM latticeve.principals p
			JOIN latticeve.system_role_bindings r ON r.principal_id = p.id AND r.role = 'system_admin'
			WHERE p.id = l.local_principal_id AND p.issuer = $1 AND p.subject = $2
				AND p.principal_type = 'user' AND p.state = 'active'
		),
		EXISTS (
			SELECT 1 FROM latticeve.local_users u
			JOIN latticeve.principals p ON p.id = u.principal_id
			WHERE p.state = 'active'
		),
		EXISTS (
			SELECT 1 FROM latticeve.local_users u
			JOIN latticeve.principals p ON p.id = u.principal_id
			JOIN latticeve.system_role_bindings r ON r.principal_id = p.id AND r.role = 'system_admin'
			WHERE p.state = 'active' AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
		)
		FROM latticeve.local_access l WHERE l.singleton`, authn.LocalAdminIssuer, authn.LocalAdminSubject).
		Scan(&status.SetupRequired, &status.LocalSignIn, &status.LocalPasswordEnabled, &status.LocalAdminPasswordEnabled)
	return status, err
}

func (c *Catalog) IssueLocalAccessCode(ctx context.Context, purpose authn.LocalAccessPurpose, codeHash []byte) error {
	if !validLocalAccessCode(purpose, codeHash) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if err := lockLocalAccess(ctx, tx, purpose); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.local_access
		SET code_hash = $1, code_expires_at = clock_timestamp() + make_interval(secs => $2)
		WHERE singleton`, codeHash, authn.LocalAccessCodeTTL.Seconds()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) RedeemLocalAccess(ctx context.Context, purpose authn.LocalAccessPurpose, codeHash, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, error) {
	if !validLocalAccessCode(purpose, codeHash) || len(sessionHash) != sha256.Size || len(csrfToken) < 32 || len(csrfToken) > 128 || expiresAt.IsZero() {
		return authn.BrowserSession{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return authn.BrowserSession{}, err
	}
	defer tx.Rollback(context.Background())
	if err := lockLocalAccess(ctx, tx, purpose); err != nil {
		return authn.BrowserSession{}, err
	}
	if purpose == authn.LocalAccessSetup {
		// A request without a live code must not lock the role table. The code
		// is checked again below in case it expires while waiting for writers.
		var valid bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.local_access
			WHERE singleton AND code_hash = $1 AND code_expires_at > clock_timestamp()
		)`, codeHash).Scan(&valid)
		if err != nil {
			return authn.BrowserSession{}, err
		}
		if !valid {
			return authn.BrowserSession{}, catalog.ErrNotFound
		}
		// All local access mutations take the singleton lock first. Block ordinary
		// role writers before rechecking and granting the first administrator.
		if _, err := tx.Exec(ctx, `LOCK TABLE latticeve.system_role_bindings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return authn.BrowserSession{}, err
		}
		status, err := localAccessStatus(ctx, tx)
		if err != nil {
			return authn.BrowserSession{}, err
		}
		if !status.SetupRequired {
			return authn.BrowserSession{}, catalog.ErrConflict
		}
	}
	// Setup clears the pending code when it changes the lifecycle to login,
	// so a code can only be redeemed for the purpose under which it was issued.
	tag, err := tx.Exec(ctx, `UPDATE latticeve.local_access SET code_hash = NULL, code_expires_at = NULL
		WHERE singleton AND code_hash = $1 AND code_expires_at > clock_timestamp()`, codeHash)
	if err != nil {
		return authn.BrowserSession{}, err
	}
	if tag.RowsAffected() == 0 {
		return authn.BrowserSession{}, catalog.ErrNotFound
	}
	if purpose == authn.LocalAccessSetup {
		if err := createLocalAdmin(ctx, tx); err != nil {
			return authn.BrowserSession{}, err
		}
	}
	session := authn.BrowserSession{
		Issuer:        authn.LocalAdminIssuer,
		Subject:       authn.LocalAdminSubject,
		PrincipalType: "user",
		CSRFToken:     csrfToken,
		ExpiresAt:     expiresAt,
	}
	if err := insertBrowserSession(ctx, tx, sessionHash, session); err != nil {
		return authn.BrowserSession{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authn.BrowserSession{}, err
	}
	return session, nil
}

func validLocalAccessCode(purpose authn.LocalAccessPurpose, codeHash []byte) bool {
	return (purpose == authn.LocalAccessSetup || purpose == authn.LocalAccessLogin) && len(codeHash) == sha256.Size
}

func lockLocalAccess(ctx context.Context, tx pgx.Tx, purpose authn.LocalAccessPurpose) error {
	if _, err := tx.Exec(ctx, `SELECT singleton FROM latticeve.local_access WHERE singleton FOR UPDATE`); err != nil {
		return err
	}
	// Use a fresh snapshot after waiting for a concurrent local access mutation.
	status, err := localAccessStatus(ctx, tx)
	if err != nil {
		return err
	}
	if (purpose == authn.LocalAccessSetup && !status.SetupRequired) || (purpose == authn.LocalAccessLogin && !status.LocalSignIn) {
		return catalog.ErrConflict
	}
	return nil
}

func createLocalAdmin(ctx context.Context, tx pgx.Tx) error {
	id, err := newUUID()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type)
		VALUES ($1, $2, $3, 'user')`, id, authn.LocalAdminIssuer, authn.LocalAdminSubject); err != nil {
		return mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.system_role_bindings (principal_id, role)
		VALUES ($1, 'system_admin')`, id); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.local_access SET local_principal_id = $1 WHERE singleton`, id)
	return err
}

// RedeemLocalSetupWithPassword consumes the one-time setup code, initializes
// break-glass local admin recovery, creates the initial local password admin
// user, and opens a browser session as that user.
func (c *Catalog) RedeemLocalSetupWithPassword(ctx context.Context, codeHash []byte, username, password, displayName, email string, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, catalog.LocalUser, error) {
	if !validLocalAccessCode(authn.LocalAccessSetup, codeHash) || len(sessionHash) != sha256.Size || len(csrfToken) < 32 || len(csrfToken) > 128 || expiresAt.IsZero() {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	normUser, err := authn.ValidateUsername(username)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	normDisplay, normEmail, err := normalizeLocalUserProfile(displayName, email)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	pwHash, err := authn.HashPassword(password)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())
	if err := lockLocalAccess(ctx, tx, authn.LocalAccessSetup); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.local_access
		WHERE singleton AND code_hash = $1 AND code_expires_at > clock_timestamp()
	)`, codeHash).Scan(&valid); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	if !valid {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE latticeve.system_role_bindings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	status, err := localAccessStatus(ctx, tx)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	if !status.SetupRequired {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.local_access SET code_hash = NULL, code_expires_at = NULL
		WHERE singleton AND code_hash = $1 AND code_expires_at > clock_timestamp()`, codeHash)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	if tag.RowsAffected() == 0 {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}
	if err := createLocalAdmin(ctx, tx); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	user, err := insertLocalUserTx(ctx, tx, normUser, pwHash, normDisplay, normEmail, "system_admin", false)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	session := authn.BrowserSession{
		Issuer:        authn.LocalAdminIssuer,
		Subject:       user.Username,
		PrincipalType: "user",
		CSRFToken:     csrfToken,
		ExpiresAt:     expiresAt,
	}
	if err := insertBrowserSession(ctx, tx, sessionHash, session); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	return session, user, nil
}
