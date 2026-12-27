package database

const storageSchemaV30 = `
CREATE TABLE IF NOT EXISTS latticeve.volumes (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	size_bytes bigint NOT NULL CHECK (size_bytes >= 1073741824 AND size_bytes % 512 = 0),
	format text NOT NULL DEFAULT 'raw' CHECK (format IN ('raw', 'qcow2')),
	state text NOT NULL DEFAULT 'available' CHECK (state IN ('creating', 'available', 'attached', 'error', 'deleting', 'deleted')),
	attached_vm_id uuid REFERENCES latticeve.virtual_machines(id) ON DELETE SET NULL,
	device_name text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS volumes_project_name_idx ON latticeve.volumes (project_id, name) WHERE state <> 'deleted';
CREATE INDEX IF NOT EXISTS volumes_project_created_idx ON latticeve.volumes (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS volumes_attached_vm_idx ON latticeve.volumes (attached_vm_id) WHERE attached_vm_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS latticeve.volume_snapshots (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	volume_id uuid NOT NULL REFERENCES latticeve.volumes(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	description text NOT NULL DEFAULT '',
	size_bytes bigint NOT NULL CHECK (size_bytes > 0),
	state text NOT NULL DEFAULT 'ready' CHECK (state IN ('creating', 'ready', 'error', 'deleting', 'deleted')),
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS volume_snapshots_project_name_idx ON latticeve.volume_snapshots (project_id, name) WHERE state <> 'deleted';
CREATE INDEX IF NOT EXISTS volume_snapshots_volume_created_idx ON latticeve.volume_snapshots (volume_id, created_at DESC);

CREATE TABLE IF NOT EXISTS latticeve.vm_snapshots (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	vm_id uuid NOT NULL REFERENCES latticeve.virtual_machines(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	description text NOT NULL DEFAULT '',
	include_memory boolean NOT NULL DEFAULT false,
	quiesce boolean NOT NULL DEFAULT false,
	size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	state text NOT NULL DEFAULT 'ready' CHECK (state IN ('creating', 'ready', 'reverting', 'error', 'deleting', 'deleted')),
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS vm_snapshots_project_name_idx ON latticeve.vm_snapshots (project_id, name) WHERE state <> 'deleted';
CREATE INDEX IF NOT EXISTS vm_snapshots_vm_created_idx ON latticeve.vm_snapshots (vm_id, created_at DESC);
`
