package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	localUserMaxFailedAttempts = 5
	localUserLockoutDuration   = 15 * time.Minute
)

const localUserSelectColumns = `u.id::text, u.principal_id::text, u.username, u.email, u.display_name,
	p.state,
	COALESCE((SELECT role FROM latticeve.system_role_bindings srb
		WHERE srb.principal_id = u.principal_id
		ORDER BY CASE role WHEN 'system_admin' THEN 0 ELSE 1 END LIMIT 1), ''),
	u.must_change_password, u.failed_attempts, u.locked_until,
	u.password_updated_at, u.last_login_at, u.created_at, u.updated_at`

func scanLocalUser(row interface{ Scan(...any) error }) (catalog.LocalUser, error) {
	var u catalog.LocalUser
	err := row.Scan(
		&u.ID, &u.PrincipalID, &u.Username, &u.Email, &u.DisplayName,
		&u.State, &u.SystemRole,
		&u.MustChangePassword, &u.FailedAttempts, &u.LockedUntil,
		&u.PasswordUpdatedAt, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	return u, err
}

func normalizeLocalUserProfile(displayName, email string) (string, string, error) {
	displayName = strings.TrimSpace(displayName)
	email = strings.TrimSpace(email)
	if !utf8.ValidString(displayName) || strings.ContainsRune(displayName, '\x00') || len([]rune(displayName)) > 128 {
		return "", "", catalog.ErrInvalidSpecification
	}
	if !utf8.ValidString(email) || strings.ContainsRune(email, '\x00') || len(email) > 320 {
		return "", "", catalog.ErrInvalidSpecification
	}
	if email != "" && (!strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n")) {
		return "", "", catalog.ErrInvalidSpecification
	}
	return displayName, email, nil
}

func validLocalSystemRole(role string) bool {
	return role == "" || role == "system_admin" || role == "system_reader"
}

func insertLocalUserTx(ctx context.Context, tx pgx.Tx, username, passwordHash, displayName, email, systemRole string, mustChange bool) (catalog.LocalUser, error) {
	principalID, err := newUUID()
	if err != nil {
		return catalog.LocalUser{}, err
	}
	userID, err := newUUID()
	if err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type, display_name, email, state)
		VALUES ($1, $2, $3, 'user', $4, $5, 'active')`,
		principalID, authn.LocalAdminIssuer, username, displayName, email); err != nil {
		return catalog.LocalUser{}, mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.local_users
		(id, principal_id, username, email, display_name, password_hash, must_change_password)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		userID, principalID, username, email, displayName, passwordHash, mustChange); err != nil {
		return catalog.LocalUser{}, mapConflict(err)
	}
	if systemRole != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.system_role_bindings (principal_id, role) VALUES ($1, $2)`,
			principalID, systemRole); err != nil {
			return catalog.LocalUser{}, mapConflict(err)
		}
	}
	return scanLocalUser(tx.QueryRow(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1`, userID))
}

func (c *Catalog) ListLocalUsers(ctx context.Context) ([]catalog.LocalUser, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		ORDER BY lower(u.username), u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.LocalUser, 0)
	for rows.Next() {
		item, err := scanLocalUser(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) GetLocalUserBySubject(ctx context.Context, subject string) (catalog.LocalUser, error) {
	subject = strings.ToLower(strings.TrimSpace(subject))
	if subject == "" || subject == authn.LocalAdminSubject {
		return catalog.LocalUser{}, catalog.ErrNotFound
	}
	item, err := scanLocalUser(c.pool.QueryRow(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE lower(u.username) = $1`, subject))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.LocalUser{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) CreateLocalUser(ctx context.Context, spec catalog.LocalUserCreateSpec) (catalog.LocalUser, error) {
	username, err := authn.ValidateUsername(spec.Username)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	displayName, email, err := normalizeLocalUserProfile(spec.DisplayName, spec.Email)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	role := strings.TrimSpace(spec.SystemRole)
	if !validLocalSystemRole(role) {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	pwHash, err := authn.HashPassword(spec.Password)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())

	item, err := insertLocalUserTx(ctx, tx, username, pwHash, displayName, email, role, spec.MustChangePassword)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LocalUser{}, err
	}
	return item, nil
}

func hasOtherActiveSystemAdminTx(ctx context.Context, tx pgx.Tx, excludePrincipalID string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.system_role_bindings srb
		JOIN latticeve.principals p ON p.id = srb.principal_id
		WHERE srb.role = 'system_admin' AND p.state = 'active' AND p.id <> $1::uuid
	)`, excludePrincipalID).Scan(&ok)
	return ok, err
}

func (c *Catalog) UpdateLocalUser(ctx context.Context, userID string, spec catalog.LocalUserUpdateSpec) (catalog.LocalUser, error) {
	if !catalog.ValidUUID(userID) {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	var newHash string
	if spec.Password != nil {
		h, err := authn.HashPassword(*spec.Password)
		if err != nil {
			return catalog.LocalUser{}, catalog.ErrInvalidSpecification
		}
		newHash = h
	}
	if spec.State != nil && *spec.State != "active" && *spec.State != "disabled" {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	if spec.SystemRole != nil && !validLocalSystemRole(strings.TrimSpace(*spec.SystemRole)) {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())

	var principalID, username, curDisplay, curEmail, curState string
	err = tx.QueryRow(ctx, `SELECT u.principal_id::text, u.username, u.display_name, u.email, p.state
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1 FOR UPDATE OF u, p`, userID).
		Scan(&principalID, &username, &curDisplay, &curEmail, &curState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.LocalUser{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.LocalUser{}, err
	}

	nextDisplay, nextEmail := curDisplay, curEmail
	if spec.DisplayName != nil {
		nextDisplay = *spec.DisplayName
	}
	if spec.Email != nil {
		nextEmail = *spec.Email
	}
	nextDisplay, nextEmail, err = normalizeLocalUserProfile(nextDisplay, nextEmail)
	if err != nil {
		return catalog.LocalUser{}, err
	}

	nextState := curState
	if spec.State != nil {
		nextState = *spec.State
	}

	removingAdmin := false
	if nextState == "disabled" && curState == "active" {
		removingAdmin = true
	}
	if spec.SystemRole != nil && strings.TrimSpace(*spec.SystemRole) != "system_admin" {
		removingAdmin = true
	}
	if removingAdmin {
		if _, err := tx.Exec(ctx, `LOCK TABLE latticeve.system_role_bindings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return catalog.LocalUser{}, err
		}
		var isAdmin bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.system_role_bindings
			WHERE principal_id = $1 AND role = 'system_admin'
		)`, principalID).Scan(&isAdmin); err != nil {
			return catalog.LocalUser{}, err
		}
		if isAdmin {
			other, err := hasOtherActiveSystemAdminTx(ctx, tx, principalID)
			if err != nil {
				return catalog.LocalUser{}, err
			}
			if !other {
				return catalog.LocalUser{}, catalog.ErrConflict
			}
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.principals
		SET display_name = $2, email = $3, state = $4, updated_at = clock_timestamp()
		WHERE id = $1`, principalID, nextDisplay, nextEmail, nextState); err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
		SET display_name = $2, email = $3, updated_at = clock_timestamp()
		WHERE id = $1`, userID, nextDisplay, nextEmail); err != nil {
		return catalog.LocalUser{}, err
	}
	if spec.Unlock {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
			SET failed_attempts = 0, locked_until = NULL, updated_at = clock_timestamp()
			WHERE id = $1`, userID); err != nil {
			return catalog.LocalUser{}, err
		}
	}
	if spec.MustChangePassword != nil {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
			SET must_change_password = $2, updated_at = clock_timestamp()
			WHERE id = $1`, userID, *spec.MustChangePassword); err != nil {
			return catalog.LocalUser{}, err
		}
	}
	if newHash != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
			SET password_hash = $2, password_updated_at = clock_timestamp(),
				failed_attempts = 0, locked_until = NULL, updated_at = clock_timestamp()
			WHERE id = $1`, userID, newHash); err != nil {
			return catalog.LocalUser{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
			SET revoked_at = clock_timestamp()
			WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`,
			authn.LocalAdminIssuer, username); err != nil {
			return catalog.LocalUser{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.api_keys
			SET state = 'revoked'
			WHERE issuer = $1 AND subject = $2 AND state = 'active'`,
			authn.LocalAdminIssuer, username); err != nil {
			return catalog.LocalUser{}, err
		}
	}
	if nextState == "disabled" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
			SET revoked_at = clock_timestamp()
			WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`,
			authn.LocalAdminIssuer, username); err != nil {
			return catalog.LocalUser{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.api_keys
			SET state = 'revoked'
			WHERE issuer = $1 AND subject = $2 AND state = 'active'`,
			authn.LocalAdminIssuer, username); err != nil {
			return catalog.LocalUser{}, err
		}
	}
	if spec.SystemRole != nil {
		role := strings.TrimSpace(*spec.SystemRole)
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.system_role_bindings WHERE principal_id = $1`, principalID); err != nil {
			return catalog.LocalUser{}, err
		}
		if role != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.system_role_bindings (principal_id, role) VALUES ($1, $2)`, principalID, role); err != nil {
				return catalog.LocalUser{}, err
			}
		}
	}

	item, err := scanLocalUser(tx.QueryRow(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1`, userID))
	if err != nil {
		return catalog.LocalUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LocalUser{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteLocalUser(ctx context.Context, userID string) error {
	if !catalog.ValidUUID(userID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var principalID, username string
	err = tx.QueryRow(ctx, `SELECT u.principal_id::text, u.username
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1 FOR UPDATE OF u, p`, userID).Scan(&principalID, &username)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `LOCK TABLE latticeve.system_role_bindings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	var isAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.system_role_bindings
		WHERE principal_id = $1 AND role = 'system_admin'
	)`, principalID).Scan(&isAdmin); err != nil {
		return err
	}
	if isAdmin {
		other, err := hasOtherActiveSystemAdminTx(ctx, tx, principalID)
		if err != nil {
			return err
		}
		if !other {
			return catalog.ErrConflict
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
		SET revoked_at = clock_timestamp()
		WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`,
		authn.LocalAdminIssuer, username); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.api_keys
		SET state = 'revoked'
		WHERE issuer = $1 AND subject = $2 AND state = 'active'`,
		authn.LocalAdminIssuer, username); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.system_role_bindings WHERE principal_id = $1`, principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.account_role_bindings WHERE principal_id = $1`, principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.project_role_bindings WHERE principal_id = $1`, principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.local_users WHERE id = $1`, userID); err != nil {
		return err
	}
	// Preserve principals row (disabled) so immutable authorization_audit FKs remain intact,
	// and free the username namespace so a deleted username can never be collided by a stale row.
	if _, err := tx.Exec(ctx, `UPDATE latticeve.principals
		SET state = 'disabled', subject = 'deleted:' || id::text, updated_at = clock_timestamp()
		WHERE id = $1`, principalID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) AuthenticateLocalPassword(ctx context.Context, username, password string, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, catalog.LocalUser, error) {
	if len(sessionHash) != sha256.Size || len(csrfToken) < 32 || len(csrfToken) > 128 || expiresAt.IsZero() {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	normUser := strings.ToLower(strings.TrimSpace(username))
	if normUser == "" || len(password) == 0 || len(password) > authn.MaxPasswordBytes {
		authn.DummyVerifyPassword(password)
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())

	var userID, storedUsername, storedHash, principalState string
	var failedAttempts int
	var lockedUntil *time.Time
	err = tx.QueryRow(ctx, `SELECT u.id::text, u.username, u.password_hash, p.state, u.failed_attempts, u.locked_until
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE lower(u.username) = $1 FOR UPDATE OF u`, normUser).
		Scan(&userID, &storedUsername, &storedHash, &principalState, &failedAttempts, &lockedUntil)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && principalState != "active") {
		authn.DummyVerifyPassword(password)
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}

	now := time.Now().UTC()
	if lockedUntil != nil && lockedUntil.After(now) {
		authn.DummyVerifyPassword(password)
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrRateLimited
	}

	if !authn.VerifyPassword(password, storedHash) {
		nextFails := failedAttempts + 1
		var nextLock *time.Time
		if nextFails >= localUserMaxFailedAttempts {
			t := now.Add(localUserLockoutDuration)
			nextLock = &t
		}
		if _, uErr := tx.Exec(ctx, `UPDATE latticeve.local_users
			SET failed_attempts = $2, locked_until = $3, updated_at = clock_timestamp()
			WHERE id = $1`, userID, nextFails, nextLock); uErr != nil {
			return authn.BrowserSession{}, catalog.LocalUser{}, uErr
		}
		if err := tx.Commit(ctx); err != nil {
			return authn.BrowserSession{}, catalog.LocalUser{}, err
		}
		if nextLock != nil {
			return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrRateLimited
		}
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
		SET failed_attempts = 0, locked_until = NULL, last_login_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1`, userID); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	session := authn.BrowserSession{
		Issuer:        authn.LocalAdminIssuer,
		Subject:       storedUsername,
		PrincipalType: "user",
		CSRFToken:     csrfToken,
		ExpiresAt:     expiresAt,
	}
	if err := insertBrowserSession(ctx, tx, sessionHash, session); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	user, err := scanLocalUser(tx.QueryRow(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1`, userID))
	if err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, err
	}
	return session, user, nil
}

func (c *Catalog) ChangeLocalUserPassword(ctx context.Context, username, currentPassword, newPassword string, keepSessionHash []byte) error {
	normUser := strings.ToLower(strings.TrimSpace(username))
	if normUser == "" || currentPassword == "" || newPassword == currentPassword {
		return catalog.ErrInvalidSpecification
	}
	newHash, err := authn.HashPassword(newPassword)
	if err != nil {
		return catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var userID, storedUsername, storedHash, principalState string
	err = tx.QueryRow(ctx, `SELECT u.id::text, u.username, u.password_hash, p.state
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE lower(u.username) = $1 FOR UPDATE OF u`, normUser).
		Scan(&userID, &storedUsername, &storedHash, &principalState)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && principalState != "active") {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !authn.VerifyPassword(currentPassword, storedHash) {
		return catalog.ErrForbidden
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
		SET password_hash = $2, must_change_password = false, failed_attempts = 0, locked_until = NULL,
			password_updated_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1`, userID, newHash); err != nil {
		return err
	}
	if len(keepSessionHash) == sha256.Size {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
			SET revoked_at = clock_timestamp()
			WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL AND token_hash <> $3`,
			authn.LocalAdminIssuer, storedUsername, keepSessionHash); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
			SET revoked_at = clock_timestamp()
			WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`,
			authn.LocalAdminIssuer, storedUsername); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.api_keys
		SET state = 'revoked'
		WHERE issuer = $1 AND subject = $2 AND state = 'active'`,
		authn.LocalAdminIssuer, storedUsername); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// BootstrapLocalAdmin creates a local system_admin user from the controller CLI
// (`latticeve create-admin`). When allowExisting is false, it refuses if any
// active system_admin already exists; otherwise it creates an additional admin.
func (c *Catalog) BootstrapLocalAdmin(ctx context.Context, spec catalog.LocalUserCreateSpec, allowExisting bool) (catalog.LocalUser, error) {
	username, err := authn.ValidateUsername(spec.Username)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	displayName, email, err := normalizeLocalUserProfile(spec.DisplayName, spec.Email)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	passwordHash, err := authn.HashPassword(spec.Password)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())

	var localPrincipalID *string
	if err := tx.QueryRow(ctx, `SELECT local_principal_id::text FROM latticeve.local_access WHERE singleton FOR UPDATE`).Scan(&localPrincipalID); err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE latticeve.system_role_bindings IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return catalog.LocalUser{}, err
	}
	var hasAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.system_role_bindings srb
		JOIN latticeve.principals p ON p.id = srb.principal_id
		WHERE srb.role = 'system_admin' AND p.state = 'active'
	)`).Scan(&hasAdmin); err != nil {
		return catalog.LocalUser{}, err
	}
	if hasAdmin && !allowExisting {
		return catalog.LocalUser{}, fmt.Errorf("%w: installation already has an active system administrator (pass --allow-existing to create another)", catalog.ErrConflict)
	}
	user, err := insertLocalUserTx(ctx, tx, username, passwordHash, displayName, email, "system_admin", spec.MustChangePassword)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	// Close initial setup permanently the first time an administrator is
	// created, and invalidate any unused initial setup code. Preserve an
	// existing marker (for example, the break-glass principal from the setup
	// flow) so login-token behavior is unchanged.
	if localPrincipalID == nil {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.local_access
			SET local_principal_id = $1, code_hash = NULL, code_expires_at = NULL
			WHERE singleton`, user.PrincipalID); err != nil {
			return catalog.LocalUser{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LocalUser{}, err
	}
	return user, nil
}

// ResetLocalUserPasswordCLI resets an existing local user's password from the
// controller CLI (`latticeve reset-password`), clears any lockout, and revokes
// all active browser sessions and API keys for that user.
func (c *Catalog) ResetLocalUserPasswordCLI(ctx context.Context, username, newPassword string, mustChange bool) (catalog.LocalUser, error) {
	normUser, err := authn.ValidateUsername(username)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}
	newHash, err := authn.HashPassword(newPassword)
	if err != nil {
		return catalog.LocalUser{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.LocalUser{}, err
	}
	defer tx.Rollback(context.Background())

	var userID, storedUsername string
	err = tx.QueryRow(ctx, `SELECT u.id::text, u.username
		FROM latticeve.local_users u
		WHERE lower(u.username) = $1 FOR UPDATE OF u`, normUser).
		Scan(&userID, &storedUsername)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.LocalUser{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.local_users
		SET password_hash = $2, must_change_password = $3, failed_attempts = 0, locked_until = NULL,
			password_updated_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1`, userID, newHash, mustChange); err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.browser_sessions
		SET revoked_at = clock_timestamp()
		WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`,
		authn.LocalAdminIssuer, storedUsername); err != nil {
		return catalog.LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.api_keys
		SET state = 'revoked'
		WHERE issuer = $1 AND subject = $2 AND state = 'active'`,
		authn.LocalAdminIssuer, storedUsername); err != nil {
		return catalog.LocalUser{}, err
	}
	user, err := scanLocalUser(tx.QueryRow(ctx, `SELECT `+localUserSelectColumns+`
		FROM latticeve.local_users u
		JOIN latticeve.principals p ON p.id = u.principal_id
		WHERE u.id = $1`, userID))
	if err != nil {
		return catalog.LocalUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LocalUser{}, err
	}
	return user, nil
}
