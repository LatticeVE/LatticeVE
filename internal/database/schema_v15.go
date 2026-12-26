package database

const vmExecutionSchemaV15 = `
ALTER TABLE latticeve.storage_pools
	ADD COLUMN reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
	ADD COLUMN last_reported_at timestamptz;

CREATE TABLE latticeve.host_storage_pools (
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	storage_pool_id uuid NOT NULL REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	local_path text NOT NULL CHECK (length(local_path) BETWEEN 1 AND 1024),
	capacity_bytes bigint NOT NULL DEFAULT 0 CHECK (capacity_bytes >= 0),
	available_bytes bigint NOT NULL DEFAULT 0 CHECK (available_bytes >= 0 AND available_bytes <= capacity_bytes),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled', 'unreachable')),
	last_reported_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (host_id, storage_pool_id)
);

CREATE INDEX host_storage_pools_pool_idx ON latticeve.host_storage_pools (storage_pool_id, state);

ALTER TABLE latticeve.virtual_machines
	ADD COLUMN host_id uuid REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	ADD COLUMN storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	ADD COLUMN root_disk_id uuid;

CREATE INDEX virtual_machines_host_idx ON latticeve.virtual_machines (host_id) WHERE host_id IS NOT NULL;

ALTER TABLE latticeve.vm_root_disk_intents
	ADD COLUMN released_at timestamptz;
`
