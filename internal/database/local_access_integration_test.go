package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

// The caller must supply a newly created disposable database.
func TestLocalAccessPostgres(t *testing.T) {
	dsn := os.Getenv("LATTICEVE_TEST_LOCAL_ACCESS_DATABASE_URL")
	if dsn == "" {
		t.Skip("LATTICEVE_TEST_LOCAL_ACCESS_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var db string
	var present bool
	if err := pool.QueryRow(ctx, `SELECT current_database(), to_regnamespace('latticeve') IS NOT NULL`).Scan(&db, &present); err != nil || db != "latticeve_local_access_disposable_test" || present {
		t.Fatalf("empty latticeve_local_access_disposable_test database required: database=%q schema exists=%t err=%v", db, present, err)
	}

	store := NewCatalog(pool)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	wantError := func(op string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", op, err, want)
		}
	}
	wantStatus := func(want authn.LocalAccessStatus) {
		t.Helper()
		got, err := store.LocalAccessStatus(ctx)
		if err != nil || got != want {
			t.Fatalf("local access status = %#v, want %#v: %v", got, want, err)
		}
	}
	digest := func(label string) []byte {
		h := sha256.Sum256([]byte(label))
		return h[:]
	}
	setup, login := authn.LocalAccessSetup, authn.LocalAccessLogin
	oldCode, setupCode, loginCode := digest("old setup code"), digest("setup code"), digest("login code")
	loginSessionHash := digest("login browser session")
	expiresAt := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	const csrfToken = "csrf-token-012345678901234567890123"
	wantRedemptionError := func(op string, purpose authn.LocalAccessPurpose, hash []byte, want error) {
		t.Helper()
		_, err := store.RedeemLocalAccess(ctx, purpose, hash, loginSessionHash, csrfToken, expiresAt)
		wantError(op, err, want)
	}
	wantSession := func(hash []byte, session authn.BrowserSession) {
		t.Helper()
		if session.Issuer != authn.LocalAdminIssuer || session.Subject != authn.LocalAdminSubject || session.PrincipalType != "user" || session.CSRFToken != csrfToken || !session.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("unexpected local session: %#v", session)
		}
		persisted, err := store.GetBrowserSession(ctx, hash)
		if err != nil || persisted.Issuer != session.Issuer || persisted.Subject != session.Subject || persisted.PrincipalType != session.PrincipalType || persisted.CSRFToken != session.CSRFToken || !persisted.ExpiresAt.Equal(session.ExpiresAt) {
			t.Fatalf("stored session = %#v, want %#v: %v", persisted, session, err)
		}
	}

	// Recreate the previous schema, preserving an existing disabled administrator
	// when upgrading. The grant must still keep local setup closed.
	wantError("initial migration", Migrate(ctx, pool), nil)
	exec(`DROP TABLE latticeve.local_access;
		UPDATE latticeve.schema_version SET version = 27 WHERE singleton;
		INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state)
			VALUES ('00000000-0000-4000-8000-000000000001', 'https://idp.example', 'prior-admin', 'user', 'disabled');
		INSERT INTO latticeve.system_role_bindings (principal_id, role)
			VALUES ('00000000-0000-4000-8000-000000000001', 'system_admin')`)
	wantError("upgrade from v27", Migrate(ctx, pool), nil)
	wantStatus(authn.LocalAccessStatus{})
	wantError("issue setup with existing admin", store.IssueLocalAccessCode(ctx, setup, setupCode), catalog.ErrConflict)
	wantError("issue login without local admin", store.IssueLocalAccessCode(ctx, login, loginCode), catalog.ErrConflict)
	wantRedemptionError("redeem setup with existing admin", setup, setupCode, catalog.ErrConflict)
	exec(`DELETE FROM latticeve.system_role_bindings WHERE principal_id = '00000000-0000-4000-8000-000000000001' AND role = 'system_admin'`)

	wantStatus(authn.LocalAccessStatus{SetupRequired: true})
	wantError("unsupported purpose", store.IssueLocalAccessCode(ctx, authn.LocalAccessPurpose("other"), setupCode), catalog.ErrInvalidSpecification)
	wantRedemptionError("malformed digest", setup, setupCode[:8], catalog.ErrInvalidSpecification)
	wantError("issue expiring setup code", store.IssueLocalAccessCode(ctx, setup, oldCode), nil)
	exec(`UPDATE latticeve.local_access SET code_expires_at = clock_timestamp() - interval '1 second' WHERE singleton`)
	wantRedemptionError("redeem expired setup code", setup, oldCode, catalog.ErrNotFound)
	wantError("issue setup code", store.IssueLocalAccessCode(ctx, setup, oldCode), nil)
	wantError("rotate setup code", store.IssueLocalAccessCode(ctx, setup, setupCode), nil)
	wantRedemptionError("redeem rotated setup code", setup, oldCode, catalog.ErrNotFound)
	wantRedemptionError("redeem wrong setup code", setup, loginCode, catalog.ErrNotFound)
	wantRedemptionError("use setup code for login", login, setupCode, catalog.ErrConflict)

	// A grant made after issuance can win against setup. Wait until setup is
	// actually blocked by the uncommitted writer before making the grant visible.
	writer, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.Background())
	_, err = writer.Exec(ctx, `INSERT INTO latticeve.system_role_bindings (principal_id, role)
		VALUES ('00000000-0000-4000-8000-000000000001', 'system_admin')`)
	wantError("insert ordinary grant", err, nil)
	writerPID := writer.Conn().PgConn().PID()
	claimResult := make(chan error, 1)
	go func() {
		_, err := store.RedeemLocalAccess(ctx, setup, setupCode, digest("setup racing ordinary grant"), csrfToken, expiresAt)
		claimResult <- err
	}()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_locks WHERE relation = 'latticeve.system_role_bindings'::regclass
				AND NOT granted AND $1::integer = ANY(pg_blocking_pids(pid))
		)`, int32(writerPID)).Scan(&blocked)
		wantError("observe blocked setup", err, nil)
		if blocked {
			break
		}
		select {
		case err := <-claimResult:
			t.Fatalf("setup did not wait for the ordinary grant: %v", err)
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("setup did not wait for the ordinary grant:", ctx.Err())
		}
	}
	tick.Stop()
	wantError("commit ordinary grant", writer.Commit(ctx), nil)
	wantError("setup after racing ordinary grant", <-claimResult, catalog.ErrConflict)
	wantStatus(authn.LocalAccessStatus{})
	exec(`DELETE FROM latticeve.system_role_bindings WHERE principal_id = '00000000-0000-4000-8000-000000000001' AND role = 'system_admin'`)

	// A failed session insert cannot close setup, leave a grant, or consume the code.
	collision := digest("existing browser session")
	wantError("seed existing session", store.CreateBrowserSession(ctx, collision, authn.BrowserSession{
		Issuer: "https://idp.example", Subject: "existing-user", PrincipalType: "user", CSRFToken: csrfToken, ExpiresAt: expiresAt,
	}), nil)
	_, err = store.RedeemLocalAccess(ctx, setup, setupCode, collision, csrfToken, expiresAt)
	wantError("redeem with conflicting session token", err, catalog.ErrConflict)
	wantStatus(authn.LocalAccessStatus{SetupRequired: true})

	// Two controllers attempt the same claim. Only the winner gets a session.
	type claim struct {
		session authn.BrowserSession
		hash    []byte
		err     error
	}
	start := make(chan struct{})
	claims := make(chan claim, 2)
	for _, label := range []string{"first setup session", "second setup session"} {
		go func(hash []byte) {
			<-start
			session, err := NewCatalog(pool).RedeemLocalAccess(ctx, setup, setupCode, hash, csrfToken, expiresAt)
			claims <- claim{session: session, hash: hash, err: err}
		}(digest(label))
	}
	close(start)
	succeeded := 0
	for range 2 {
		result := <-claims
		if result.err == nil {
			succeeded++
			wantSession(result.hash, result.session)
			continue
		}
		wantError("losing setup claim", result.err, catalog.ErrConflict)
		_, err := store.GetBrowserSession(ctx, result.hash)
		wantError("losing claim session", err, catalog.ErrNotFound)
	}
	if succeeded != 1 {
		t.Fatalf("successful setup claims = %d, want 1", succeeded)
	}
	wantStatus(authn.LocalAccessStatus{LocalSignIn: true})
	wantRedemptionError("replay setup code", setup, setupCode, catalog.ErrConflict)
	wantRedemptionError("use consumed setup code for login", login, setupCode, catalog.ErrNotFound)
	wantError("issue login code", store.IssueLocalAccessCode(ctx, login, loginCode), nil)
	wantRedemptionError("use login code for setup", setup, loginCode, catalog.ErrConflict)
	wantRedemptionError("redeem wrong login code", login, setupCode, catalog.ErrNotFound)
	session, err := store.RedeemLocalAccess(ctx, login, loginCode, loginSessionHash, csrfToken, expiresAt)
	wantError("redeem login code", err, nil)
	wantSession(loginSessionHash, session)
	wantRedemptionError("replay login code", login, loginCode, catalog.ErrNotFound)

	wantError("issue login code before removing role", store.IssueLocalAccessCode(ctx, login, loginCode), nil)
	exec(`DELETE FROM latticeve.system_role_bindings r USING latticeve.principals p
		WHERE r.principal_id = p.id AND r.role = 'system_admin' AND p.issuer = $1 AND p.subject = $2`, authn.LocalAdminIssuer, authn.LocalAdminSubject)
	wantStatus(authn.LocalAccessStatus{})
	wantError("reopen setup after removing role", store.IssueLocalAccessCode(ctx, setup, setupCode), catalog.ErrConflict)
	wantError("issue login after removing role", store.IssueLocalAccessCode(ctx, login, loginCode), catalog.ErrConflict)
	wantRedemptionError("redeem login after removing role", login, loginCode, catalog.ErrConflict)
	exec(`DELETE FROM latticeve.principals WHERE issuer = $1 AND subject = $2`, authn.LocalAdminIssuer, authn.LocalAdminSubject)
	wantStatus(authn.LocalAccessStatus{})
	wantRedemptionError("reopen setup after removing principal", setup, setupCode, catalog.ErrConflict)

	// Reset local_access + system_role_bindings to test CLI BootstrapLocalAdmin (latticeve create-admin).
	exec(`UPDATE latticeve.local_access SET local_principal_id = NULL, code_hash = NULL, code_expires_at = NULL WHERE singleton`)
	exec(`DELETE FROM latticeve.system_role_bindings`)
	wantStatus(authn.LocalAccessStatus{SetupRequired: true})

	// Issue a pending setup code first to verify BootstrapLocalAdmin invalidates it.
	wantError("issue setup code before create-admin", store.IssueLocalAccessCode(ctx, setup, setupCode), nil)
	bootAdmin, err := store.BootstrapLocalAdmin(ctx, catalog.LocalUserCreateSpec{
		Username: "Admin", Password: "bootstrap-admin-pw-2026", Email: "admin@example.com", DisplayName: "Bootstrap Admin", MustChangePassword: true,
	}, false)
	if err != nil || bootAdmin.Username != "admin" || bootAdmin.SystemRole != "system_admin" || !bootAdmin.MustChangePassword {
		t.Fatalf("BootstrapLocalAdmin initial = %#v err=%v", bootAdmin, err)
	}
	var marker string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(local_principal_id::text, '') FROM latticeve.local_access WHERE singleton`).Scan(&marker); err != nil || marker != bootAdmin.PrincipalID {
		t.Fatalf("local_access completion marker = %q, want %q: %v", marker, bootAdmin.PrincipalID, err)
	}
	wantStatus(authn.LocalAccessStatus{LocalPasswordEnabled: true, LocalAdminPasswordEnabled: true})
	wantRedemptionError("old setup code rejected after create-admin", setup, setupCode, catalog.ErrConflict)

	// Second BootstrapLocalAdmin without allowExisting must conflict; with allowExisting=true succeeds.
	if _, err := store.BootstrapLocalAdmin(ctx, catalog.LocalUserCreateSpec{
		Username: "admin2", Password: "second-admin-pw-2026",
	}, false); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("BootstrapLocalAdmin without allowExisting err = %v, want ErrConflict", err)
	}
	bootAdmin2, err := store.BootstrapLocalAdmin(ctx, catalog.LocalUserCreateSpec{
		Username: "admin2", Password: "second-admin-pw-2026",
	}, true)
	if err != nil || bootAdmin2.Username != "admin2" || bootAdmin2.SystemRole != "system_admin" {
		t.Fatalf("BootstrapLocalAdmin with allowExisting=true = %#v err=%v", bootAdmin2, err)
	}

	// ResetLocalUserPasswordCLI clears lockout, rotates password, sets must_change_password,
	// and revokes active browser sessions and API keys.
	admin2SessHash := digest("admin2-before-cli-reset")
	if _, _, err := store.AuthenticateLocalPassword(ctx, "admin2", "second-admin-pw-2026", admin2SessHash, csrfToken, expiresAt); err != nil {
		t.Fatalf("AuthenticateLocalPassword admin2: %v", err)
	}
	_, admin2APIKey, err := store.CreateAPIKey(ctx, catalog.Principal{Issuer: authn.LocalAdminIssuer, Subject: "admin2", Type: "user"}, catalog.APIKeySpec{Name: "admin2-cli-reset"})
	if err != nil {
		t.Fatalf("CreateAPIKey admin2: %v", err)
	}
	exec(`UPDATE latticeve.local_users SET failed_attempts = 5, locked_until = clock_timestamp() + interval '10 minutes' WHERE id = $1`, bootAdmin2.ID)
	resetUser, err := store.ResetLocalUserPasswordCLI(ctx, "ADMIN2", "recovered-admin2-pw-2026", true)
	if err != nil || resetUser.Username != "admin2" || !resetUser.MustChangePassword || resetUser.FailedAttempts != 0 || resetUser.LockedUntil != nil {
		t.Fatalf("ResetLocalUserPasswordCLI = %#v err=%v", resetUser, err)
	}
	if _, err := store.GetBrowserSession(ctx, admin2SessHash); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected browser session revoked after CLI reset, err=%v", err)
	}
	if _, err := store.AuthenticateAPIKey(ctx, admin2APIKey); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected API key revoked after CLI reset, err=%v", err)
	}
	admin2SessAfter := digest("admin2-after-cli-reset")
	if _, _, err := store.AuthenticateLocalPassword(ctx, "admin2", "second-admin-pw-2026", admin2SessAfter, csrfToken, expiresAt); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected old password rejected after CLI reset, err=%v", err)
	}
	if _, _, err := store.AuthenticateLocalPassword(ctx, "admin2", "recovered-admin2-pw-2026", admin2SessAfter, csrfToken, expiresAt); err != nil {
		t.Fatalf("expected new password accepted after CLI reset, err=%v", err)
	}
	if _, err := store.ResetLocalUserPasswordCLI(ctx, "no-such-user", "recovered-admin2-pw-2026", false); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("ResetLocalUserPasswordCLI unknown user err = %v, want ErrNotFound", err)
	}

	// Removing the local administrator roles must not reopen initial setup
	// because create-admin recorded a permanent completion marker.
	exec(`DELETE FROM latticeve.system_role_bindings srb USING latticeve.principals p
		WHERE srb.principal_id = p.id AND srb.role = 'system_admin' AND p.issuer = $1`, authn.LocalAdminIssuer)
	wantStatus(authn.LocalAccessStatus{LocalPasswordEnabled: true})
	wantError("issue setup after deleting local admin roles", store.IssueLocalAccessCode(ctx, setup, setupCode), catalog.ErrConflict)
}
