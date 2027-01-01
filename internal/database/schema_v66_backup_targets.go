package database

// backupTargetsSchemaV66 adds off-cluster backup repository targets (S3-compatible
// object stores and dedicated NFS backup exports).
const backupTargetsSchemaV66 = `
CREATE TABLE IF NOT EXISTS latticeve.backup_targets (
	id uuid PRIMARY KEY,
	name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128),
	description text NOT NULL DEFAULT '',
	kind text NOT NULL CHECK (kind IN ('s3', 'nfs')),
	enabled boolean NOT NULL DEFAULT true,
	is_default boolean NOT NULL DEFAULT false,
	s3_endpoint text NOT NULL DEFAULT '',
	s3_region text NOT NULL DEFAULT '',
	s3_bucket text NOT NULL DEFAULT '',
	s3_prefix text NOT NULL DEFAULT '',
	s3_access_key_id text NOT NULL DEFAULT '',
	s3_secret_access_key_enc text NOT NULL DEFAULT '',
	s3_force_path_style boolean NOT NULL DEFAULT true,
	s3_insecure_skip_verify boolean NOT NULL DEFAULT false,
	s3_ca_cert_pem text NOT NULL DEFAULT '',
	nfs_server text NOT NULL DEFAULT '',
	nfs_export_path text NOT NULL DEFAULT '',
	nfs_mount_options text NOT NULL DEFAULT '',
	nfs_local_path text NOT NULL DEFAULT '',
	last_tested_at timestamptz,
	last_test_ok boolean,
	last_test_message text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS backup_targets_name_idx ON latticeve.backup_targets (lower(name));
CREATE UNIQUE INDEX IF NOT EXISTS backup_targets_default_idx ON latticeve.backup_targets (is_default) WHERE is_default = true;
`
