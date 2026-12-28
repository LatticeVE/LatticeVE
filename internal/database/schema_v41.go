package database

const storageAndImportSchemaV41 = `
ALTER TABLE latticeve.templates
	ADD COLUMN IF NOT EXISTS source_url text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS source_sha256 text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS import_error text NOT NULL DEFAULT '';

ALTER TABLE latticeve.jobs
	DROP CONSTRAINT IF EXISTS jobs_resource_type_check;
ALTER TABLE latticeve.jobs
	ADD CONSTRAINT jobs_resource_type_check CHECK (resource_type IN ('vm', 'storage'));
ALTER TABLE latticeve.jobs
	DROP CONSTRAINT IF EXISTS jobs_action_check;
ALTER TABLE latticeve.jobs
	ADD CONSTRAINT jobs_action_check CHECK (action IN (
		'create', 'start', 'stop', 'delete',
		'volume_attach', 'volume_detach', 'volume_resize',
		'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
		'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete'
	));
ALTER TABLE latticeve.jobs
	ADD COLUMN IF NOT EXISTS host_id uuid REFERENCES latticeve.hosts(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS jobs_storage_host_claim_idx
	ON latticeve.jobs (host_id, available_at, created_at) WHERE resource_type = 'storage';

ALTER TABLE latticeve.volumes
	DROP CONSTRAINT IF EXISTS volumes_state_check;
ALTER TABLE latticeve.volumes
	ADD CONSTRAINT volumes_state_check CHECK (state IN (
		'creating', 'available', 'attached', 'attaching', 'detaching',
		'resizing', 'error', 'deleting', 'deleted'
	));

ALTER TABLE latticeve.volume_snapshots
	ADD COLUMN IF NOT EXISTS host_id uuid REFERENCES latticeve.hosts(id) ON DELETE SET NULL,
	ADD COLUMN IF NOT EXISTS storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	ADD COLUMN IF NOT EXISTS format text NOT NULL DEFAULT 'raw' CHECK (format IN ('raw', 'qcow2')),
	ADD COLUMN IF NOT EXISTS error text NOT NULL DEFAULT '';

ALTER TABLE latticeve.vm_snapshots
	ADD COLUMN IF NOT EXISTS host_id uuid REFERENCES latticeve.hosts(id) ON DELETE SET NULL,
	ADD COLUMN IF NOT EXISTS disks jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(disks) = 'array'),
	ADD COLUMN IF NOT EXISTS error text NOT NULL DEFAULT '';
`
