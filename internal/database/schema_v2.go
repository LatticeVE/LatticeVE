package database

const infrastructureSchemaV2 = `
CREATE TABLE latticeve.zones (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	description text NOT NULL DEFAULT '',
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE latticeve.hosts (
	id uuid PRIMARY KEY,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 253),
	management_address inet NOT NULL,
	state text NOT NULL DEFAULT 'discovered' CHECK (state IN ('discovered', 'enabled', 'disabled', 'maintenance', 'unreachable')),
	cpus integer NOT NULL CHECK (cpus > 0),
	memory_bytes bigint NOT NULL CHECK (memory_bytes > 0),
	agent_version text NOT NULL DEFAULT '',
	last_heartbeat_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (zone_id, name),
	UNIQUE (management_address)
);

CREATE TABLE latticeve.storage_pools (
	id uuid PRIMARY KEY,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	backend text NOT NULL CHECK (backend IN ('directory', 'lvm', 'ceph')),
	capacity_bytes bigint NOT NULL CHECK (capacity_bytes > 0),
	available_bytes bigint NOT NULL CHECK (available_bytes >= 0 AND available_bytes <= capacity_bytes),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled', 'unreachable')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (zone_id, name)
);

CREATE TABLE latticeve.templates (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	image_ref text NOT NULL CHECK (length(image_ref) > 0),
	os_type text NOT NULL CHECK (length(os_type) > 0),
	minimum_cpus integer NOT NULL DEFAULT 1 CHECK (minimum_cpus > 0),
	minimum_memory_bytes bigint NOT NULL CHECK (minimum_memory_bytes > 0),
	state text NOT NULL DEFAULT 'preparing' CHECK (state IN ('preparing', 'ready', 'disabled', 'error')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE latticeve.vm_offerings (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	cpus integer NOT NULL CHECK (cpus > 0),
	memory_bytes bigint NOT NULL CHECK (memory_bytes > 0),
	root_disk_bytes bigint NOT NULL CHECK (root_disk_bytes > 0),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE latticeve.accounts (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE latticeve.projects (
	id uuid PRIMARY KEY,
	account_id uuid NOT NULL REFERENCES latticeve.accounts(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (account_id, name)
);

CREATE TABLE latticeve.project_quotas (
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	resource text NOT NULL CHECK (resource IN ('instances', 'vcpus', 'memory_bytes', 'storage_bytes', 'public_ipv4')),
	hard_limit bigint NOT NULL CHECK (hard_limit >= 0),
	PRIMARY KEY (project_id, resource)
);

CREATE INDEX hosts_zone_state_idx ON latticeve.hosts (zone_id, state);
CREATE INDEX storage_pools_zone_state_idx ON latticeve.storage_pools (zone_id, state);
CREATE INDEX projects_account_state_idx ON latticeve.projects (account_id, state);
`
