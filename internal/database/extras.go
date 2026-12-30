package database

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) GetProjectQuotas(ctx context.Context, projectID string) ([]catalog.QuotaUsage, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, catalog.ErrNotFound
	}

	var usedInstances, usedCPUs, usedMemory, usedDisk int64
	if err := c.pool.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0), COALESCE(sum(root_disk_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).
		Scan(&usedInstances, &usedCPUs, &usedMemory, &usedDisk); err != nil {
		return nil, err
	}

	var usedVolumeDisk int64
	if err := c.pool.QueryRow(ctx, `SELECT COALESCE(sum(GREATEST(size_bytes, pending_size_bytes)),0) FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted'`, projectID).
		Scan(&usedVolumeDisk); err != nil {
		return nil, err
	}
	usedDisk += usedVolumeDisk
	var usedTemplateDisk int64
	if err := c.pool.QueryRow(ctx, `SELECT COALESCE(sum(raw_size_bytes),0) FROM latticeve.templates WHERE project_id = $1 AND raw_size_bytes IS NOT NULL`, projectID).
		Scan(&usedTemplateDisk); err != nil {
		return nil, err
	}
	usedDisk += usedTemplateDisk

	var usedPublicIPs int64
	if err := c.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM latticeve.ip_allocations WHERE project_id = $1 AND allocation_type = 'public') +
		(SELECT count(*) FROM latticeve.floating_ips WHERE project_id = $1 AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.networks WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.vpcs WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting')`,
		projectID).Scan(&usedPublicIPs); err != nil {
		return nil, err
	}

	limits := make(map[string]int64)
	rows, err := c.pool.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, projectID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var res string
		var lim int64
		if err := rows.Scan(&res, &lim); err != nil {
			rows.Close()
			return nil, err
		}
		limits[res] = lim
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	usedByRes := []struct {
		res  string
		used int64
	}{
		{"instances", usedInstances},
		{"vcpus", usedCPUs},
		{"memory_bytes", usedMemory},
		{"storage_bytes", usedDisk},
		{"public_ipv4", usedPublicIPs},
	}
	out := make([]catalog.QuotaUsage, 0, len(usedByRes))
	for _, entry := range usedByRes {
		item := catalog.QuotaUsage{Resource: entry.res, Used: entry.used}
		if lim, ok := limits[entry.res]; ok {
			v := lim
			item.Limit = &v
		}
		out = append(out, item)
	}
	return out, nil
}

func validateOpenSSHPublicKey(raw string) (normalized, fingerprint string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") || len(trimmed) > 8192 {
		return "", "", catalog.ErrInvalidSpecification
	}
	if strings.Contains(trimmed, "PRIVATE KEY") {
		return "", "", catalog.ErrInvalidSpecification
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return "", "", catalog.ErrInvalidSpecification
	}
	keyType := fields[0]
	switch keyType {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
	default:
		return "", "", catalog.ErrInvalidSpecification
	}
	wire, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(wire) < 8 {
		return "", "", catalog.ErrInvalidSpecification
	}
	sum := sha256.Sum256(wire)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return trimmed, fp, nil
}

func appendSSHString(buf *bytes.Buffer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	buf.Write(lenBuf[:])
	buf.Write(b)
}

func generateEd25519Keypair(comment string) (pubKey, privPEM, fingerprint string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	var wire bytes.Buffer
	appendSSHString(&wire, []byte("ssh-ed25519"))
	appendSSHString(&wire, pub)
	wireBytes := wire.Bytes()
	sum := sha256.Sum256(wireBytes)
	fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	pubKey = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wireBytes)
	if comment != "" {
		pubKey += " " + comment
	}

	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return "", "", "", err
	}
	var privSec bytes.Buffer
	privSec.Write(check[:])
	privSec.Write(check[:])
	appendSSHString(&privSec, []byte("ssh-ed25519"))
	appendSSHString(&privSec, pub)
	appendSSHString(&privSec, priv)
	appendSSHString(&privSec, []byte(comment))
	for pad := 1; privSec.Len()%8 != 0; pad++ {
		privSec.WriteByte(byte(pad))
	}

	var outer bytes.Buffer
	outer.WriteString("openssh-key-v1\x00")
	appendSSHString(&outer, []byte("none"))
	appendSSHString(&outer, []byte("none"))
	appendSSHString(&outer, nil)
	var nkeys [4]byte
	binary.BigEndian.PutUint32(nkeys[:], 1)
	outer.Write(nkeys[:])
	appendSSHString(&outer, wireBytes)
	appendSSHString(&outer, privSec.Bytes())

	privPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: outer.Bytes(),
	}))
	return pubKey, privPEM, fingerprint, nil
}

func resolveProjectSSHKeys(ctx context.Context, tx pgx.Tx, projectID string, keyIDs []string) ([]string, error) {
	unique := make([]string, 0, len(keyIDs))
	seen := make(map[string]struct{}, len(keyIDs))
	for _, id := range keyIDs {
		if !catalog.ValidUUID(id) {
			return nil, catalog.ErrInvalidSpecification
		}
		lower := strings.ToLower(id)
		if _, ok := seen[lower]; !ok {
			seen[lower] = struct{}{}
			unique = append(unique, lower)
		}
	}
	if len(unique) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT public_key FROM latticeve.ssh_keys WHERE project_id = $1 AND id = ANY($2::uuid[]) ORDER BY name`, projectID, unique)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]string, 0, len(unique))
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(keys) != len(unique) {
		return nil, catalog.ErrNotFound
	}
	return keys, nil
}

func injectCloudInitSSHKeys(userData string, keys []string) string {
	if len(keys) == 0 {
		return userData
	}
	var block strings.Builder
	block.WriteString("ssh_authorized_keys:\n")
	added := 0
	for _, k := range keys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
			continue
		}
		block.WriteString("  - ")
		block.WriteString(strconv.Quote(trimmed))
		block.WriteByte('\n')
		added++
	}
	if added == 0 {
		return userData
	}
	trimmed := strings.TrimSpace(userData)
	if trimmed == "" {
		return "#cloud-config\n" + block.String()
	}
	if !strings.HasSuffix(userData, "\n") {
		userData += "\n"
	}
	return userData + block.String()
}

func (c *Catalog) ListSSHKeys(ctx context.Context, projectID string) ([]catalog.SSHKey, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, name, public_key, fingerprint, created_at
		FROM latticeve.ssh_keys WHERE project_id = $1 ORDER BY name, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.SSHKey, 0)
	for rows.Next() {
		var k catalog.SSHKey
		if err := rows.Scan(&k.ID, &k.ProjectID, &k.Name, &k.PublicKey, &k.Fingerprint, &k.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, k)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateSSHKey(ctx context.Context, spec catalog.SSHKeySpec) (catalog.SSHKey, string, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || name == "" || len([]rune(name)) > 128 {
		return catalog.SSHKey{}, "", catalog.ErrInvalidSpecification
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return catalog.SSHKey{}, "", catalog.ErrInvalidSpecification
		}
	}
	var pubKey, privPEM, fp string
	var err error
	if strings.TrimSpace(spec.PublicKey) == "" {
		pubKey, privPEM, fp, err = generateEd25519Keypair(name)
		if err != nil {
			return catalog.SSHKey{}, "", err
		}
		if pubKey, fp, err = validateOpenSSHPublicKey(pubKey); err != nil {
			return catalog.SSHKey{}, "", err
		}
	} else {
		pubKey, fp, err = validateOpenSSHPublicKey(spec.PublicKey)
		if err != nil {
			return catalog.SSHKey{}, "", err
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.SSHKey{}, "", err
	}
	var item catalog.SSHKey
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.ssh_keys (id, project_id, name, public_key, fingerprint)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id::text, project_id::text, name, public_key, fingerprint, created_at`,
		id, spec.ProjectID, name, pubKey, fp).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.PublicKey, &item.Fingerprint, &item.CreatedAt)
	if err != nil {
		return catalog.SSHKey{}, "", mapConflict(err)
	}
	return item, privPEM, nil
}

func (c *Catalog) DeleteSSHKey(ctx context.Context, projectID, keyID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(keyID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.ssh_keys WHERE id = $1 AND project_id = $2`, keyID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

const inviteColumns = `id::text, scope, coalesce(account_id::text, ''), coalesce(project_id::text, ''),
	email, role, state, expires_at, invited_by_subject, accepted_by_subject, created_at, updated_at`

func scanInvite(row interface{ Scan(...any) error }) (catalog.Invite, error) {
	var item catalog.Invite
	err := row.Scan(&item.ID, &item.Scope, &item.AccountID, &item.ProjectID,
		&item.Email, &item.Role, &item.State, &item.ExpiresAt,
		&item.InvitedBySubject, &item.AcceptedBySubject, &item.CreatedAt, &item.UpdatedAt)
	return item, err
}

func inviteRoleAllowed(scope, role string) bool {
	if scope == "account" {
		return role == "account_admin" || role == "account_reader"
	}
	return scope == "project" && (role == "project_admin" || role == "project_operator" || role == "project_reader")
}

func (c *Catalog) ListInvites(ctx context.Context, scope, scopeID string) ([]catalog.Invite, error) {
	if (scope != "account" && scope != "project") || !catalog.ValidUUID(scopeID) {
		return nil, catalog.ErrInvalidSpecification
	}
	col := "project_id"
	if scope == "account" {
		col = "account_id"
	}
	rows, err := c.pool.Query(ctx, `SELECT `+inviteColumns+` FROM latticeve.invites
		WHERE scope = $1 AND `+col+` = $2 ORDER BY created_at DESC, id`, scope, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Invite, 0)
	for rows.Next() {
		item, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateInvite(ctx context.Context, actor catalog.Principal, spec catalog.InviteSpec) (catalog.Invite, string, error) {
	email := strings.TrimSpace(spec.Email)
	if !validIdentity(actor) || !inviteRoleAllowed(spec.Scope, spec.Role) || !catalog.ValidUUID(spec.ScopeID) ||
		email == "" || len([]rune(email)) > 254 || !strings.Contains(email, "@") {
		return catalog.Invite{}, "", catalog.ErrInvalidSpecification
	}
	ttlHours := spec.ExpiresInHours
	if ttlHours <= 0 {
		ttlHours = 72
	}
	if ttlHours > 720 {
		ttlHours = 720
	}

	var scopeOK bool
	var err error
	if spec.Scope == "account" {
		err = c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.accounts WHERE id = $1 AND state = 'enabled')`, spec.ScopeID).Scan(&scopeOK)
	} else {
		err = c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects p JOIN latticeve.accounts a ON a.id = p.account_id
			WHERE p.id = $1 AND p.state = 'enabled' AND a.state = 'enabled')`, spec.ScopeID).Scan(&scopeOK)
	}
	if err != nil {
		return catalog.Invite{}, "", err
	}
	if !scopeOK {
		return catalog.Invite{}, "", catalog.ErrNotFound
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return catalog.Invite{}, "", err
	}
	rawToken := base64.RawURLEncoding.EncodeToString(raw[:])
	tokenHash := sha256.Sum256([]byte(rawToken))

	id, err := newUUID()
	if err != nil {
		return catalog.Invite{}, "", err
	}
	var acctArg, projArg any
	if spec.Scope == "account" {
		acctArg = spec.ScopeID
	} else {
		projArg = spec.ScopeID
	}
	expiresAt := time.Now().UTC().Add(time.Duration(ttlHours) * time.Hour)
	item, err := scanInvite(c.pool.QueryRow(ctx, `INSERT INTO latticeve.invites
		(id, scope, account_id, project_id, email, role, token_hash, invited_by_issuer, invited_by_subject, expires_at)
		VALUES ($1, $2, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10)
		RETURNING `+inviteColumns,
		id, spec.Scope, acctArg, projArg, email, spec.Role, tokenHash[:], actor.Issuer, actor.Subject, expiresAt))
	if err != nil {
		return catalog.Invite{}, "", mapConflict(err)
	}
	return item, rawToken, nil
}

func (c *Catalog) RevokeInvite(ctx context.Context, scope, scopeID, inviteID string) error {
	if (scope != "account" && scope != "project") || !catalog.ValidUUID(scopeID) || !catalog.ValidUUID(inviteID) {
		return catalog.ErrInvalidSpecification
	}
	col := "project_id"
	if scope == "account" {
		col = "account_id"
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.invites SET state = 'revoked', updated_at = clock_timestamp()
		WHERE id = $1 AND scope = $2 AND `+col+` = $3 AND state = 'pending'`, inviteID, scope, scopeID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) AcceptInvite(ctx context.Context, actor catalog.Principal, rawToken string) (catalog.Invite, catalog.Member, error) {
	if !validIdentity(actor) || strings.TrimSpace(rawToken) == "" {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrInvalidSpecification
	}
	tokenHash := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}
	defer tx.Rollback(context.Background())

	item, err := scanInvite(tx.QueryRow(ctx, `SELECT `+inviteColumns+` FROM latticeve.invites
		WHERE token_hash = $1 FOR UPDATE`, tokenHash[:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}
	if item.State != "pending" {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrConflict
	}
	if time.Now().UTC().After(item.ExpiresAt) {
		_, _ = tx.Exec(ctx, `UPDATE latticeve.invites SET state = 'expired', updated_at = clock_timestamp() WHERE id = $1`, item.ID)
		_ = tx.Commit(ctx)
		return catalog.Invite{}, catalog.Member{}, catalog.ErrConflict
	}

	if !validRole(item.Scope, item.Role) {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrInvalidSpecification
	}
	scopeID := item.ProjectID
	if item.Scope == "account" {
		scopeID = item.AccountID
	}
	if err := lockMembershipScope(ctx, tx, item.Scope, scopeID); err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}

	var principalID string
	var principalState string
	err = tx.QueryRow(ctx, `SELECT id::text, state FROM latticeve.principals WHERE issuer = $1 AND subject = $2 FOR SHARE`,
		actor.Issuer, actor.Subject).Scan(&principalID, &principalState)
	if errors.Is(err, pgx.ErrNoRows) {
		principalID, err = newUUID()
		if err != nil {
			return catalog.Invite{}, catalog.Member{}, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state)
			VALUES ($1, $2, $3, $4, 'active') RETURNING id::text`,
			principalID, actor.Issuer, actor.Subject, actor.Type).Scan(&principalID)
	}
	if err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}
	if principalState != "" && principalState != "active" {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrForbidden
	}

	var tag pgconn.CommandTag
	if item.Scope == "account" {
		tag, err = tx.Exec(ctx, `INSERT INTO latticeve.account_role_bindings AS current (account_id, principal_id, role)
			VALUES ($1, $2, $3)
			ON CONFLICT (account_id, principal_id) DO UPDATE SET role = EXCLUDED.role
			WHERE current.role IS DISTINCT FROM EXCLUDED.role`,
			item.AccountID, principalID, item.Role)
		if err != nil {
			return catalog.Invite{}, catalog.Member{}, fmt.Errorf("bind account role: %w", err)
		}
	} else {
		tag, err = tx.Exec(ctx, `INSERT INTO latticeve.project_role_bindings AS current (project_id, principal_id, role)
			VALUES ($1, $2, $3)
			ON CONFLICT (project_id, principal_id) DO UPDATE SET role = EXCLUDED.role
			WHERE current.role IS DISTINCT FROM EXCLUDED.role`,
			item.ProjectID, principalID, item.Role)
		if err != nil {
			return catalog.Invite{}, catalog.Member{}, fmt.Errorf("bind project role: %w", err)
		}
	}
	if tag.RowsAffected() > 0 {
		auditActorID := principalID
		var inviterID string
		if qErr := tx.QueryRow(ctx, `SELECT p.id::text FROM latticeve.invites i
			JOIN latticeve.principals p ON p.issuer = i.invited_by_issuer AND p.subject = i.invited_by_subject
			WHERE i.id = $1 LIMIT 1`, item.ID).Scan(&inviterID); qErr == nil && inviterID != "" {
			auditActorID = inviterID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.authorization_audit (actor_id, target_id, scope_type, scope_id, action, role)
			VALUES ($1, $2, $3, $4, 'grant', $5)`,
			auditActorID, principalID, item.Scope, scopeID, item.Role); err != nil {
			return catalog.Invite{}, catalog.Member{}, fmt.Errorf("record authorization audit: %w", err)
		}
	}

	item, err = scanInvite(tx.QueryRow(ctx, `UPDATE latticeve.invites
		SET state = 'accepted', accepted_by_issuer = $2, accepted_by_subject = $3, updated_at = clock_timestamp()
		WHERE id = $1 RETURNING `+inviteColumns, item.ID, actor.Issuer, actor.Subject))
	if err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Invite{}, catalog.Member{}, err
	}
	member := catalog.Member{
		ID: principalID, Issuer: actor.Issuer, Subject: actor.Subject,
		PrincipalType: actor.Type, Role: item.Role,
	}
	return item, member, nil
}
