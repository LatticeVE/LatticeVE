package database

const vmDiskIntentSchemaV13 = `
CREATE TABLE latticeve.vm_root_disk_intents (
	id uuid PRIMARY KEY,
	vm_id uuid NOT NULL UNIQUE REFERENCES latticeve.virtual_machines(id) ON DELETE RESTRICT,
	create_job_id uuid NOT NULL UNIQUE REFERENCES latticeve.jobs(id) ON DELETE RESTRICT,
	vm_generation bigint NOT NULL CHECK (vm_generation > 0),
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	storage_pool_id uuid NOT NULL REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	size_bytes bigint NOT NULL CHECK (size_bytes > 0)
);`
