package database

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	maxOIDCStatesPerProvider = 1024
	maxOIDCStatesTotal       = 4096
)

func (c *Catalog) SaveOIDCState(ctx context.Context, stateHash []byte, state authn.OIDCState) error {
	if len(stateHash) != sha256.Size || state.ProviderName == "" || state.Issuer == "" || len(state.Nonce) < 16 || len(state.CodeVerifier) < 43 || state.RedirectPath == "" {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('latticeve.oidc_auth_states'), 0)`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.oidc_auth_states
		WHERE expires_at < clock_timestamp()
			OR (consumed_at IS NOT NULL AND consumed_at < clock_timestamp() - interval '1 hour')`); err != nil {
		return err
	}
	var providerActive, totalActive int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE provider_name = $1), count(*)
		FROM latticeve.oidc_auth_states
		WHERE consumed_at IS NULL AND expires_at > clock_timestamp()`, state.ProviderName).Scan(&providerActive, &totalActive); err != nil {
		return err
	}
	// Keep the table bounded by evicting the oldest pending states rather than
	// letting an unauthenticated flood globally block legitimate login.
	if providerActive >= maxOIDCStatesPerProvider {
		evict := providerActive - maxOIDCStatesPerProvider + 1
		tag, err := tx.Exec(ctx, `DELETE FROM latticeve.oidc_auth_states
			WHERE state_hash IN (
				SELECT state_hash FROM latticeve.oidc_auth_states
				WHERE provider_name = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()
				ORDER BY created_at ASC, state_hash ASC
				LIMIT $1
			)`, evict, state.ProviderName)
		if err != nil {
			return err
		}
		totalActive -= int(tag.RowsAffected())
	}
	if totalActive >= maxOIDCStatesTotal {
		evict := totalActive - maxOIDCStatesTotal + 1
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.oidc_auth_states
			WHERE state_hash IN (
				SELECT state_hash FROM latticeve.oidc_auth_states
				WHERE consumed_at IS NULL AND expires_at > clock_timestamp()
				ORDER BY created_at ASC, state_hash ASC
				LIMIT $1
			)`, evict); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.oidc_auth_states
		(state_hash, provider_name, issuer, nonce, code_verifier, redirect_path, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		stateHash, state.ProviderName, state.Issuer, state.Nonce, state.CodeVerifier, state.RedirectPath, state.ExpiresAt); err != nil {
		return mapConflict(err)
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ConsumeOIDCState(ctx context.Context, stateHash []byte) (authn.OIDCState, error) {
	if len(stateHash) != sha256.Size {
		return authn.OIDCState{}, catalog.ErrNotFound
	}
	var state authn.OIDCState
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.oidc_auth_states
		SET consumed_at = clock_timestamp()
		WHERE state_hash = $1 AND consumed_at IS NULL AND expires_at > clock_timestamp()
		RETURNING provider_name, issuer, nonce, code_verifier, redirect_path, expires_at`,
		stateHash).Scan(&state.ProviderName, &state.Issuer, &state.Nonce, &state.CodeVerifier, &state.RedirectPath, &state.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return authn.OIDCState{}, catalog.ErrNotFound
	}
	return state, err
}

func (c *Catalog) CreateBrowserSession(ctx context.Context, tokenHash []byte, session authn.BrowserSession) error {
	if len(tokenHash) != sha256.Size || session.Issuer == "" || session.Subject == "" || (session.PrincipalType != "user" && session.PrincipalType != "service") || len(session.CSRFToken) < 32 {
		return catalog.ErrInvalidSpecification
	}
	if _, err := c.pool.Exec(ctx, `DELETE FROM latticeve.browser_sessions
		WHERE expires_at < clock_timestamp()
			OR (revoked_at IS NOT NULL AND revoked_at < clock_timestamp() - interval '24 hours')`); err != nil {
		return err
	}
	return insertBrowserSession(ctx, c.pool, tokenHash, session)
}

func insertBrowserSession(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, tokenHash []byte, session authn.BrowserSession) error {
	_, err := db.Exec(ctx, `INSERT INTO latticeve.browser_sessions
		(token_hash, issuer, subject, principal_type, csrf_token, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		tokenHash, session.Issuer, session.Subject, session.PrincipalType, session.CSRFToken, session.ExpiresAt)
	return mapConflict(err)
}

func (c *Catalog) GetBrowserSession(ctx context.Context, tokenHash []byte) (authn.BrowserSession, error) {
	if len(tokenHash) != sha256.Size {
		return authn.BrowserSession{}, catalog.ErrNotFound
	}
	var session authn.BrowserSession
	err := c.pool.QueryRow(ctx, `SELECT bs.issuer, bs.subject, bs.principal_type, bs.csrf_token, bs.expires_at
		FROM latticeve.browser_sessions bs
		WHERE bs.token_hash = $1 AND bs.revoked_at IS NULL AND bs.expires_at > clock_timestamp()
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.principals p
				WHERE p.issuer = bs.issuer AND p.subject = bs.subject AND p.state <> 'active'
			)`,
		tokenHash).Scan(&session.Issuer, &session.Subject, &session.PrincipalType, &session.CSRFToken, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return authn.BrowserSession{}, catalog.ErrNotFound
	}
	return session, err
}

func (c *Catalog) RevokeBrowserSession(ctx context.Context, tokenHash []byte) error {
	if len(tokenHash) != sha256.Size {
		return nil
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.browser_sessions
		SET revoked_at = clock_timestamp()
		WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash)
	return err
}
