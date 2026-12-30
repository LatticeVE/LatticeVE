package database

const hardeningSchemaV51 = `
-- Track the target capacity of an in-flight online volume resize so concurrent
-- storage_bytes quota checks reserve the full requested size.
ALTER TABLE latticeve.volumes
	ADD COLUMN IF NOT EXISTS pending_size_bytes bigint NOT NULL DEFAULT 0
	CHECK (pending_size_bytes >= 0);

-- #17: Allow host-side volume_delete storage jobs.
ALTER TABLE latticeve.jobs
	DROP CONSTRAINT IF EXISTS jobs_action_check;
ALTER TABLE latticeve.jobs
	ADD CONSTRAINT jobs_action_check CHECK (action IN (
		'create', 'start', 'stop', 'delete', 'migrate',
		'volume_attach', 'volume_detach', 'volume_resize', 'volume_delete',
		'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
		'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone'
	));
`
