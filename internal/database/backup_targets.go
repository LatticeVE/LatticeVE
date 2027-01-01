package database

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/backup"
	"github.com/latticeve/latticeve/internal/catalog"
)

const backupTargetColumns = `id::text, name, description, kind, enabled, is_default,
	s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_id,
	(s3_secret_access_key_enc <> ''), s3_force_path_style, s3_insecure_skip_verify,
	(s3_ca_cert_pem <> ''),
	nfs_server, nfs_export_path, nfs_mount_options, nfs_local_path,
	last_tested_at, last_test_ok, last_test_message, created_at, updated_at`

var (
	s3BucketRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	nfsMountOptsRe  = regexp.MustCompile(`^[A-Za-z0-9,=._-]*$`)
	metadataBlockV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.100.100.200/32"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	metadataBlockV6 = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
	}
)

func isBlockedBackupHost(host string) bool {
	h := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
	if h == "" || strings.ContainsAny(h, " \t\r\n\x00'\"`$;|&<>\\/@") {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "metadata.google.internal" || h == "metadata.goog" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.Zone() != "" {
			return true
		}
		if addr.Is4() {
			for _, p := range metadataBlockV4 {
				if p.Contains(addr) {
					return true
				}
			}
		} else {
			for _, p := range metadataBlockV6 {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

func validateCleanAbsPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\r\n\t\x00") || len(p) > 512 {
		return "", fmt.Errorf("%w: path must be an absolute path without control characters", catalog.ErrInvalidSpecification)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path must not contain '..' segments", catalog.ErrInvalidSpecification)
		}
	}
	return path.Clean(p), nil
}

func validateS3Endpoint(raw string) (string, error) {
	ep := strings.TrimSpace(raw)
	if ep == "" || len(ep) > 2048 || strings.ContainsAny(ep, "\r\n\t\x00") {
		return "", fmt.Errorf("%w: s3_endpoint must be a valid http or https URL", catalog.ErrInvalidSpecification)
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: s3_endpoint must use http:// or https:// scheme with a host", catalog.ErrInvalidSpecification)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: s3_endpoint must not contain userinfo, query parameters, or fragments", catalog.ErrInvalidSpecification)
	}
	if isBlockedBackupHost(u.Hostname()) {
		return "", fmt.Errorf("%w: s3_endpoint host is not allowed", catalog.ErrInvalidSpecification)
	}
	return strings.TrimRight(ep, "/"), nil
}

func validateBackupTargetFields(t *catalog.BackupTarget, secretKey, caCertPEM string, requireSecret bool) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || len([]rune(t.Name)) > 128 || !utf8.ValidString(t.Name) || strings.ContainsAny(t.Name, "\r\n\t\x00") {
		return fmt.Errorf("%w: name must be 1-128 characters", catalog.ErrInvalidSpecification)
	}
	t.Description = strings.TrimSpace(t.Description)
	if len([]rune(t.Description)) > 512 || !utf8.ValidString(t.Description) || strings.ContainsRune(t.Description, '\x00') {
		return fmt.Errorf("%w: description must be at most 512 characters", catalog.ErrInvalidSpecification)
	}
	t.Kind = strings.ToLower(strings.TrimSpace(t.Kind))
	switch t.Kind {
	case "s3":
		ep, err := validateS3Endpoint(t.S3Endpoint)
		if err != nil {
			return err
		}
		t.S3Endpoint = ep
		t.S3Region = strings.TrimSpace(t.S3Region)
		if t.S3Region == "" {
			t.S3Region = "us-east-1"
		}
		if len(t.S3Region) > 64 || strings.ContainsAny(t.S3Region, " \t\r\n\x00/") {
			return fmt.Errorf("%w: s3_region is invalid", catalog.ErrInvalidSpecification)
		}
		t.S3Bucket = strings.TrimSpace(t.S3Bucket)
		if !s3BucketRe.MatchString(t.S3Bucket) || strings.Contains(t.S3Bucket, "..") {
			return fmt.Errorf("%w: s3_bucket must be a valid DNS-style bucket name (3-63 chars, lowercase)", catalog.ErrInvalidSpecification)
		}
		t.S3Prefix = strings.Trim(strings.TrimSpace(t.S3Prefix), "/")
		if len(t.S3Prefix) > 256 || strings.ContainsAny(t.S3Prefix, "\r\n\t\x00") {
			return fmt.Errorf("%w: s3_prefix is invalid", catalog.ErrInvalidSpecification)
		}
		for _, seg := range strings.Split(t.S3Prefix, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: s3_prefix must not contain '..' segments", catalog.ErrInvalidSpecification)
			}
		}
		t.S3AccessKeyID = strings.TrimSpace(t.S3AccessKeyID)
		if t.S3AccessKeyID == "" || len(t.S3AccessKeyID) > 256 || strings.ContainsAny(t.S3AccessKeyID, "\r\n\t\x00") {
			return fmt.Errorf("%w: s3_access_key_id is required", catalog.ErrInvalidSpecification)
		}
		if requireSecret && strings.TrimSpace(secretKey) == "" {
			return fmt.Errorf("%w: s3_secret_access_key is required", catalog.ErrInvalidSpecification)
		}
		if strings.ContainsRune(secretKey, '\x00') || len(secretKey) > 1024 {
			return fmt.Errorf("%w: s3_secret_access_key is invalid", catalog.ErrInvalidSpecification)
		}
		if ca := strings.TrimSpace(caCertPEM); ca != "" {
			if len(ca) > 65536 {
				return fmt.Errorf("%w: s3_ca_cert_pem is too large", catalog.ErrInvalidSpecification)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(ca)) {
				return fmt.Errorf("%w: s3_ca_cert_pem must contain valid PEM certificate(s)", catalog.ErrInvalidSpecification)
			}
		}
		t.NFSServer = ""
		t.NFSExportPath = ""
		t.NFSMountOptions = ""
		t.NFSLocalPath = ""
	case "nfs":
		t.NFSServer = strings.TrimSpace(t.NFSServer)
		if isBlockedBackupHost(t.NFSServer) || len(t.NFSServer) > 253 {
			return fmt.Errorf("%w: nfs_server must be a valid hostname or IP address", catalog.ErrInvalidSpecification)
		}
		exportPath, err := validateCleanAbsPath(t.NFSExportPath)
		if err != nil || exportPath == "" {
			return fmt.Errorf("%w: nfs_export_path must be an absolute path without '..'", catalog.ErrInvalidSpecification)
		}
		t.NFSExportPath = exportPath
		t.NFSMountOptions = strings.TrimSpace(t.NFSMountOptions)
		if len(t.NFSMountOptions) > 256 || !nfsMountOptsRe.MatchString(t.NFSMountOptions) {
			return fmt.Errorf("%w: nfs_mount_options contains disallowed characters", catalog.ErrInvalidSpecification)
		}
		localPath, err := validateCleanAbsPath(t.NFSLocalPath)
		if err != nil {
			return fmt.Errorf("%w: nfs_local_path must be an absolute path without '..'", catalog.ErrInvalidSpecification)
		}
		if localPath == "" {
			return fmt.Errorf("%w: nfs_local_path is required for NFS backup targets", catalog.ErrInvalidSpecification)
		}
		localPath, err = backup.ValidateNFSLocalPath(localPath)
		if err != nil {
			return err
		}
		t.NFSLocalPath = localPath
		t.S3Endpoint = ""
		t.S3Region = ""
		t.S3Bucket = ""
		t.S3Prefix = ""
		t.S3AccessKeyID = ""
		t.S3ForcePathStyle = true
		t.S3InsecureSkipVerify = false
	default:
		return fmt.Errorf("%w: kind must be 's3' or 'nfs'", catalog.ErrInvalidSpecification)
	}
	return nil
}

func scanBackupTarget(row pgx.Row) (catalog.BackupTarget, error) {
	var t catalog.BackupTarget
	err := row.Scan(
		&t.ID, &t.Name, &t.Description, &t.Kind, &t.Enabled, &t.IsDefault,
		&t.S3Endpoint, &t.S3Region, &t.S3Bucket, &t.S3Prefix, &t.S3AccessKeyID,
		&t.HasSecretKey, &t.S3ForcePathStyle, &t.S3InsecureSkipVerify,
		&t.HasCACert,
		&t.NFSServer, &t.NFSExportPath, &t.NFSMountOptions, &t.NFSLocalPath,
		&t.LastTestedAt, &t.LastTestOK, &t.LastTestMessage, &t.CreatedAt, &t.UpdatedAt,
	)
	return t, err
}

func (c *Catalog) ListBackupTargets(ctx context.Context) ([]catalog.BackupTarget, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+backupTargetColumns+`
		FROM latticeve.backup_targets
		ORDER BY is_default DESC, lower(name) ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.BackupTarget, 0)
	for rows.Next() {
		item, err := scanBackupTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) GetBackupTarget(ctx context.Context, targetID string) (catalog.BackupTarget, error) {
	if !catalog.ValidUUID(targetID) {
		return catalog.BackupTarget{}, catalog.ErrInvalidSpecification
	}
	item, err := scanBackupTarget(c.pool.QueryRow(ctx, `SELECT `+backupTargetColumns+`
		FROM latticeve.backup_targets WHERE id = $1::uuid`, targetID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	return item, err
}

const backupTargetCredentialQuery = `SELECT id::text, name, description, kind, enabled, is_default,
		s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_id,
		(s3_secret_access_key_enc <> ''), s3_force_path_style, s3_insecure_skip_verify,
		(s3_ca_cert_pem <> ''),
		nfs_server, nfs_export_path, nfs_mount_options, nfs_local_path,
		last_tested_at, last_test_ok, last_test_message, created_at, updated_at,
		s3_secret_access_key_enc, s3_ca_cert_pem
	FROM latticeve.backup_targets WHERE id = $1::uuid`

func scanBackupTargetCredentials(ctx context.Context, row pgx.Row) (catalog.BackupTargetCredentials, error) {
	var (
		t         catalog.BackupTarget
		secretEnc string
		caPEM     string
	)
	err := row.Scan(
		&t.ID, &t.Name, &t.Description, &t.Kind, &t.Enabled, &t.IsDefault,
		&t.S3Endpoint, &t.S3Region, &t.S3Bucket, &t.S3Prefix, &t.S3AccessKeyID,
		&t.HasSecretKey, &t.S3ForcePathStyle, &t.S3InsecureSkipVerify,
		&t.HasCACert,
		&t.NFSServer, &t.NFSExportPath, &t.NFSMountOptions, &t.NFSLocalPath,
		&t.LastTestedAt, &t.LastTestOK, &t.LastTestMessage, &t.CreatedAt, &t.UpdatedAt,
		&secretEnc, &caPEM,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupTargetCredentials{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.BackupTargetCredentials{}, err
	}
	creds := catalog.BackupTargetCredentials{Target: t, S3CACertPEM: caPEM}
	if t.Kind == "s3" && secretEnc != "" {
		plain, err := decryptScopedText("backup_target", "backup_targets:s3_secret:"+t.ID, secretEnc, false)
		if err != nil {
			return catalog.BackupTargetCredentials{}, err
		}
		creds.S3SecretAccessKey = plain
	}
	return creds, nil
}

func (c *Catalog) GetBackupTargetCredentials(ctx context.Context, targetID string) (catalog.BackupTargetCredentials, error) {
	if !catalog.ValidUUID(targetID) {
		return catalog.BackupTargetCredentials{}, catalog.ErrInvalidSpecification
	}
	return scanBackupTargetCredentials(ctx, c.pool.QueryRow(ctx, backupTargetCredentialQuery, targetID))
}

func getBackupTargetCredentialsTx(ctx context.Context, tx pgx.Tx, targetID string) (catalog.BackupTargetCredentials, error) {
	if !catalog.ValidUUID(targetID) {
		return catalog.BackupTargetCredentials{}, catalog.ErrInvalidSpecification
	}
	return scanBackupTargetCredentials(ctx, tx.QueryRow(ctx, backupTargetCredentialQuery, targetID))
}

func (c *Catalog) CreateBackupTarget(ctx context.Context, spec catalog.BackupTargetSpec) (catalog.BackupTarget, error) {
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	forcePathStyle := true
	if spec.S3ForcePathStyle != nil {
		forcePathStyle = *spec.S3ForcePathStyle
	}
	t := catalog.BackupTarget{
		Name:                 spec.Name,
		Description:          spec.Description,
		Kind:                 spec.Kind,
		Enabled:              enabled,
		IsDefault:            spec.IsDefault,
		S3Endpoint:           spec.S3Endpoint,
		S3Region:             spec.S3Region,
		S3Bucket:             spec.S3Bucket,
		S3Prefix:             spec.S3Prefix,
		S3AccessKeyID:        spec.S3AccessKeyID,
		S3ForcePathStyle:     forcePathStyle,
		S3InsecureSkipVerify: spec.S3InsecureSkipVerify,
		NFSServer:            spec.NFSServer,
		NFSExportPath:        spec.NFSExportPath,
		NFSMountOptions:      spec.NFSMountOptions,
		NFSLocalPath:         spec.NFSLocalPath,
	}
	secret := strings.TrimSpace(spec.S3SecretAccessKey)
	caPEM := strings.TrimSpace(spec.S3CACertPEM)
	if err := validateBackupTargetFields(&t, secret, caPEM, true); err != nil {
		return catalog.BackupTarget{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.BackupTarget{}, err
	}
	secretEnc := ""
	if t.Kind == "s3" {
		secretEnc, err = encryptScopedText("backup_target", "backup_targets:s3_secret:"+id, secret)
		if err != nil {
			return catalog.BackupTarget{}, err
		}
	} else {
		caPEM = ""
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.BackupTarget{}, err
	}
	defer tx.Rollback(context.Background())

	if t.IsDefault {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.backup_targets SET is_default = false, updated_at = clock_timestamp() WHERE is_default = true`); err != nil {
			return catalog.BackupTarget{}, err
		}
	}
	created, err := scanBackupTarget(tx.QueryRow(ctx, `INSERT INTO latticeve.backup_targets
		(id, name, description, kind, enabled, is_default,
		 s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_id, s3_secret_access_key_enc, s3_force_path_style, s3_insecure_skip_verify, s3_ca_cert_pem,
		 nfs_server, nfs_export_path, nfs_mount_options, nfs_local_path)
		VALUES ($1::uuid, $2, $3, $4, $5, $6,
		        $7, $8, $9, $10, $11, $12, $13, $14, $15,
		        $16, $17, $18, $19)
		RETURNING `+backupTargetColumns,
		id, t.Name, t.Description, t.Kind, t.Enabled, t.IsDefault,
		t.S3Endpoint, t.S3Region, t.S3Bucket, t.S3Prefix, t.S3AccessKeyID, secretEnc, t.S3ForcePathStyle, t.S3InsecureSkipVerify, caPEM,
		t.NFSServer, t.NFSExportPath, t.NFSMountOptions, t.NFSLocalPath))
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.BackupTarget{}, fmt.Errorf("%w: backup target name already exists", catalog.ErrConflict)
		}
		return catalog.BackupTarget{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.BackupTarget{}, err
	}
	return created, nil
}

func (c *Catalog) UpdateBackupTarget(ctx context.Context, targetID string, spec catalog.BackupTargetUpdateSpec) (catalog.BackupTarget, error) {
	if !catalog.ValidUUID(targetID) {
		return catalog.BackupTarget{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.BackupTarget{}, err
	}
	defer tx.Rollback(context.Background())

	var (
		t         catalog.BackupTarget
		secretEnc string
		caPEM     string
	)
	err = tx.QueryRow(ctx, `SELECT id::text, name, description, kind, enabled, is_default,
			s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_id,
			(s3_secret_access_key_enc <> ''), s3_force_path_style, s3_insecure_skip_verify,
			(s3_ca_cert_pem <> ''),
			nfs_server, nfs_export_path, nfs_mount_options, nfs_local_path,
			last_tested_at, last_test_ok, last_test_message, created_at, updated_at,
			s3_secret_access_key_enc, s3_ca_cert_pem
		FROM latticeve.backup_targets WHERE id = $1::uuid FOR UPDATE`, targetID).Scan(
		&t.ID, &t.Name, &t.Description, &t.Kind, &t.Enabled, &t.IsDefault,
		&t.S3Endpoint, &t.S3Region, &t.S3Bucket, &t.S3Prefix, &t.S3AccessKeyID,
		&t.HasSecretKey, &t.S3ForcePathStyle, &t.S3InsecureSkipVerify,
		&t.HasCACert,
		&t.NFSServer, &t.NFSExportPath, &t.NFSMountOptions, &t.NFSLocalPath,
		&t.LastTestedAt, &t.LastTestOK, &t.LastTestMessage, &t.CreatedAt, &t.UpdatedAt,
		&secretEnc, &caPEM,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.BackupTarget{}, err
	}

	if spec.Name != nil {
		t.Name = *spec.Name
	}
	if spec.Description != nil {
		t.Description = *spec.Description
	}
	if spec.Enabled != nil {
		t.Enabled = *spec.Enabled
	}
	if spec.IsDefault != nil {
		t.IsDefault = *spec.IsDefault
	}
	if spec.S3Endpoint != nil {
		t.S3Endpoint = *spec.S3Endpoint
	}
	if spec.S3Region != nil {
		t.S3Region = *spec.S3Region
	}
	if spec.S3Bucket != nil {
		t.S3Bucket = *spec.S3Bucket
	}
	if spec.S3Prefix != nil {
		t.S3Prefix = *spec.S3Prefix
	}
	if spec.S3AccessKeyID != nil {
		t.S3AccessKeyID = *spec.S3AccessKeyID
	}
	if spec.S3ForcePathStyle != nil {
		t.S3ForcePathStyle = *spec.S3ForcePathStyle
	}
	if spec.S3InsecureSkipVerify != nil {
		t.S3InsecureSkipVerify = *spec.S3InsecureSkipVerify
	}
	if spec.S3CACertSet {
		caPEM = strings.TrimSpace(*spec.S3CACertPEM)
	}
	if spec.NFSServer != nil {
		t.NFSServer = *spec.NFSServer
	}
	if spec.NFSExportPath != nil {
		t.NFSExportPath = *spec.NFSExportPath
	}
	if spec.NFSMountOptions != nil {
		t.NFSMountOptions = *spec.NFSMountOptions
	}
	if spec.NFSLocalPath != nil {
		t.NFSLocalPath = *spec.NFSLocalPath
	}

	newSecret := ""
	if spec.S3SecretAccessKey != nil {
		newSecret = strings.TrimSpace(*spec.S3SecretAccessKey)
	}
	if err := validateBackupTargetFields(&t, newSecret, caPEM, t.Kind == "s3" && secretEnc == ""); err != nil {
		return catalog.BackupTarget{}, err
	}
	if t.Kind == "s3" && newSecret != "" {
		secretEnc, err = encryptScopedText("backup_target", "backup_targets:s3_secret:"+t.ID, newSecret)
		if err != nil {
			return catalog.BackupTarget{}, err
		}
	}
	if t.Kind != "s3" {
		secretEnc = ""
		caPEM = ""
	}
	if t.IsDefault {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.backup_targets SET is_default = false, updated_at = clock_timestamp() WHERE is_default = true AND id <> $1::uuid`, t.ID); err != nil {
			return catalog.BackupTarget{}, err
		}
	}
	updated, err := scanBackupTarget(tx.QueryRow(ctx, `UPDATE latticeve.backup_targets SET
		name = $2, description = $3, enabled = $4, is_default = $5,
		s3_endpoint = $6, s3_region = $7, s3_bucket = $8, s3_prefix = $9,
		s3_access_key_id = $10, s3_secret_access_key_enc = $11,
		s3_force_path_style = $12, s3_insecure_skip_verify = $13, s3_ca_cert_pem = $14,
		nfs_server = $15, nfs_export_path = $16, nfs_mount_options = $17, nfs_local_path = $18,
		updated_at = clock_timestamp()
		WHERE id = $1::uuid
		RETURNING `+backupTargetColumns,
		t.ID, t.Name, t.Description, t.Enabled, t.IsDefault,
		t.S3Endpoint, t.S3Region, t.S3Bucket, t.S3Prefix,
		t.S3AccessKeyID, secretEnc,
		t.S3ForcePathStyle, t.S3InsecureSkipVerify, caPEM,
		t.NFSServer, t.NFSExportPath, t.NFSMountOptions, t.NFSLocalPath))
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.BackupTarget{}, fmt.Errorf("%w: backup target name already exists", catalog.ErrConflict)
		}
		return catalog.BackupTarget{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.BackupTarget{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteBackupTarget(ctx context.Context, targetID string) error {
	if !catalog.ValidUUID(targetID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var lockedID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.backup_targets WHERE id = $1::uuid FOR UPDATE`, targetID).Scan(&lockedID); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	var policyRefs, liveBackups bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM latticeve.backup_policies WHERE backup_target_id = $1::uuid),
		EXISTS (SELECT 1 FROM latticeve.backups WHERE backup_target_id = $1::uuid AND state <> 'deleted')`, targetID).
		Scan(&policyRefs, &liveBackups); err != nil {
		return err
	}
	if policyRefs || liveBackups {
		return fmt.Errorf("%w: backup target is referenced by existing policies or backups", catalog.ErrConflict)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.backups WHERE backup_target_id = $1::uuid AND state = 'deleted'`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.backup_targets WHERE id = $1::uuid`, targetID); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: backup target is referenced by existing policies or backups", catalog.ErrConflict)
		}
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) RecordBackupTargetTest(ctx context.Context, targetID string, ok bool, message string) (catalog.BackupTarget, error) {
	if !catalog.ValidUUID(targetID) {
		return catalog.BackupTarget{}, catalog.ErrInvalidSpecification
	}
	msg := strings.TrimSpace(message)
	if len([]rune(msg)) > 512 {
		msg = string([]rune(msg)[:512])
	}
	updated, err := scanBackupTarget(c.pool.QueryRow(ctx, `UPDATE latticeve.backup_targets
		SET last_tested_at = clock_timestamp(), last_test_ok = $2, last_test_message = $3, updated_at = clock_timestamp()
		WHERE id = $1::uuid
		RETURNING `+backupTargetColumns, targetID, ok, msg))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	return updated, err
}
