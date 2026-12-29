package database

const vmStorageMaturitySchemaV45 = `
ALTER TABLE latticeve.virtual_machines
	DROP CONSTRAINT IF EXISTS virtual_machines_state_check;
ALTER TABLE latticeve.virtual_machines
	ADD CONSTRAINT virtual_machines_state_check CHECK (
		state IN ('queued', 'provisioning', 'running', 'stopped', 'migrating', 'error', 'deleting', 'deleted')
	);

ALTER TABLE latticeve.jobs
	DROP CONSTRAINT IF EXISTS jobs_action_check;
ALTER TABLE latticeve.jobs
	ADD CONSTRAINT jobs_action_check CHECK (action IN (
		'create', 'start', 'stop', 'delete', 'migrate',
		'volume_attach', 'volume_detach', 'volume_resize',
		'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
		'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone'
	));

CREATE TABLE IF NOT EXISTS latticeve.vm_migrations (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	vm_id uuid NOT NULL REFERENCES latticeve.virtual_machines(id) ON DELETE CASCADE,
	source_host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	target_host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	mode text NOT NULL CHECK (mode IN ('cold', 'live')),
	state text NOT NULL CHECK (state IN ('migrating', 'completed', 'failed')),
	error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	completed_at timestamptz
);

CREATE INDEX IF NOT EXISTS vm_migrations_vm_created_idx
	ON latticeve.vm_migrations (vm_id, created_at DESC);

CREATE TABLE IF NOT EXISTS latticeve.snapshot_policies (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	target_type text NOT NULL CHECK (target_type IN ('vm', 'volume')),
	target_id uuid NOT NULL,
	interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 15 AND 43200),
	retention_count integer NOT NULL CHECK (retention_count BETWEEN 1 AND 100),
	retention_days integer NOT NULL DEFAULT 0 CHECK (retention_days BETWEEN 0 AND 3650),
	quiesce boolean NOT NULL DEFAULT false,
	enabled boolean NOT NULL DEFAULT true,
	last_run_at timestamptz,
	next_run_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	last_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	UNIQUE (project_id, name)
);

CREATE INDEX IF NOT EXISTS snapshot_policies_due_idx
	ON latticeve.snapshot_policies (enabled, next_run_at);

ALTER TABLE latticeve.vm_snapshots
	ADD COLUMN IF NOT EXISTS policy_id uuid REFERENCES latticeve.snapshot_policies(id) ON DELETE SET NULL;

ALTER TABLE latticeve.volume_snapshots
	ADD COLUMN IF NOT EXISTS policy_id uuid REFERENCES latticeve.snapshot_policies(id) ON DELETE SET NULL;
`
