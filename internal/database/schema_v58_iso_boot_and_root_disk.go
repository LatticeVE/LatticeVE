package database

// isoBootAndRootDiskSchemaV58 enables:
//   - ISO-based OS installation on libvirt VMs (nullable virtual_machines.template_id + iso_id)
//   - Secondary Storage ISO import/upload metadata (state='preparing', raw_sha256, source_url, architecture)
//   - Exporting stopped VMs into reusable templates (templates.source_vm_id)
const isoBootAndRootDiskSchemaV58 = `
ALTER TABLE latticeve.virtual_machines
	ALTER COLUMN template_id DROP NOT NULL;

ALTER TABLE latticeve.virtual_machines
	ADD COLUMN IF NOT EXISTS iso_id uuid REFERENCES latticeve.isos(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS virtual_machines_iso_idx
	ON latticeve.virtual_machines (iso_id)
	WHERE iso_id IS NOT NULL AND state <> 'deleted';

ALTER TABLE latticeve.templates
	ADD COLUMN IF NOT EXISTS source_vm_id uuid REFERENCES latticeve.virtual_machines(id) ON DELETE SET NULL;

DO $$
DECLARE
	c record;
BEGIN
	FOR c IN
		SELECT conname
		FROM pg_constraint
		WHERE conrelid = 'latticeve.isos'::regclass
			AND contype = 'c'
			AND (
				pg_get_constraintdef(oid) LIKE '%url%'
				OR pg_get_constraintdef(oid) LIKE '%state%'
				OR conname IN ('isos_state_v58_check', 'isos_raw_sha256_len_check')
			)
	LOOP
		EXECUTE format('ALTER TABLE latticeve.isos DROP CONSTRAINT IF EXISTS %I', c.conname);
	END LOOP;
END $$;

ALTER TABLE latticeve.isos
	ADD COLUMN IF NOT EXISTS architecture text NOT NULL DEFAULT 'amd64' CHECK (architecture IN ('amd64', 'arm64')),
	ADD COLUMN IF NOT EXISTS raw_sha256 bytea,
	ADD COLUMN IF NOT EXISTS source_url text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS source_sha256 text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS import_error text NOT NULL DEFAULT '';

ALTER TABLE latticeve.isos
	DROP CONSTRAINT IF EXISTS isos_state_v58_check,
	ADD CONSTRAINT isos_state_v58_check CHECK (state IN ('preparing', 'ready', 'error', 'deleting', 'deleted'));

ALTER TABLE latticeve.isos
	DROP CONSTRAINT IF EXISTS isos_raw_sha256_len_check,
	ADD CONSTRAINT isos_raw_sha256_len_check CHECK (raw_sha256 IS NULL OR octet_length(raw_sha256) = 32);

CREATE INDEX IF NOT EXISTS isos_pending_imports_idx
	ON latticeve.isos (updated_at, id)
	WHERE state = 'preparing' AND source_url <> '';

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE action NOT IN (
			'create', 'start', 'stop', 'delete', 'migrate',
			'volume_attach', 'volume_detach', 'volume_resize', 'volume_delete',
			'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
			'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone',
			'vm_export_template'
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
				'vm_export_template'
			));
	END IF;
END $$;
`
