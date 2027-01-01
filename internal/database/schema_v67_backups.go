package database

// backupsSchemaV67 adds scheduled backup policies and off-cluster backups for
// VMs, data volumes, and K3s cluster etcd manifests, plus backup job actions.
const backupsSchemaV67 = `
CREATE TABLE IF NOT EXISTS latticeve.backup_policies (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128),
	source_type text NOT NULL CHECK (source_type IN ('vm', 'volume', 'k3s_cluster')),
	source_id uuid NOT NULL,
	backup_target_id uuid NOT NULL REFERENCES latticeve.backup_targets(id) ON DELETE RESTRICT,
	interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 15 AND 43200),
	retention_count integer NOT NULL DEFAULT 7 CHECK (retention_count BETWEEN 1 AND 100),
	retention_days integer NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 0 AND 3650),
	quiesce boolean NOT NULL DEFAULT false,
	enabled boolean NOT NULL DEFAULT true,
	last_run_at timestamptz,
	next_run_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	last_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS backup_policies_project_name_idx ON latticeve.backup_policies (project_id, lower(name));
CREATE INDEX IF NOT EXISTS backup_policies_due_idx ON latticeve.backup_policies (next_run_at, id) WHERE enabled = true;

CREATE TABLE IF NOT EXISTS latticeve.backups (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	policy_id uuid REFERENCES latticeve.backup_policies(id) ON DELETE SET NULL,
	backup_target_id uuid NOT NULL REFERENCES latticeve.backup_targets(id) ON DELETE RESTRICT,
	source_type text NOT NULL CHECK (source_type IN ('vm', 'volume', 'k3s_cluster')),
	source_id uuid NOT NULL,
	source_name text NOT NULL DEFAULT '',
	source_zone_id uuid,
	source_host_id uuid,
	name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128),
	object_key text NOT NULL,
	size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	sha256 text NOT NULL DEFAULT '',
	manifest jsonb NOT NULL DEFAULT '{}'::jsonb,
	state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'ready', 'restoring', 'deleting', 'deleted', 'error')),
	error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	completed_at timestamptz,
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS backups_project_state_idx ON latticeve.backups (project_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS backups_policy_state_idx ON latticeve.backups (policy_id, state, created_at DESC) WHERE policy_id IS NOT NULL;

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE action NOT IN (
			'create', 'start', 'stop', 'delete', 'migrate',
			'volume_attach', 'volume_detach', 'volume_resize', 'volume_delete',
			'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
			'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone',
			'vm_export_template',
			'backup_create', 'backup_restore', 'backup_delete'
		)
	) THEN
		ALTER TABLE latticeve.jobs
			DROP CONSTRAINT IF EXISTS jobs_action_check;
		ALTER TABLE latticeve.jobs
			ADD CONSTRAINT jobs_action_check CHECK (action IN (
				'create', 'start', 'stop', 'delete', 'migrate',
				'volume_attach', 'volume_detach', 'volume_resize', 'volume_delete',
				'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
				'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone',
				'vm_export_template',
				'backup_create', 'backup_restore', 'backup_delete'
			));
	END IF;
END $$;
`
