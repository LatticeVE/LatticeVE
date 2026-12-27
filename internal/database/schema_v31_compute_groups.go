package database

const computeGroupsSchemaV31 = `
CREATE TABLE IF NOT EXISTS latticeve.instance_groups (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	description text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, name)
);

CREATE TABLE IF NOT EXISTS latticeve.instance_group_members (
	instance_group_id uuid NOT NULL REFERENCES latticeve.instance_groups(id) ON DELETE CASCADE,
	vm_id uuid NOT NULL REFERENCES latticeve.virtual_machines(id) ON DELETE CASCADE,
	added_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (instance_group_id, vm_id)
);

CREATE TABLE IF NOT EXISTS latticeve.affinity_groups (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	type text NOT NULL CHECK (type IN ('host_anti_affinity', 'host_affinity')),
	description text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, name)
);

CREATE TABLE IF NOT EXISTS latticeve.affinity_group_members (
	affinity_group_id uuid NOT NULL REFERENCES latticeve.affinity_groups(id) ON DELETE CASCADE,
	vm_id uuid NOT NULL REFERENCES latticeve.virtual_machines(id) ON DELETE CASCADE,
	added_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (affinity_group_id, vm_id)
);

CREATE TABLE IF NOT EXISTS latticeve.autoscale_groups (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	template_id uuid NOT NULL REFERENCES latticeve.templates(id) ON DELETE RESTRICT,
	offering_id uuid NOT NULL REFERENCES latticeve.vm_offerings(id) ON DELETE RESTRICT,
	network_id uuid REFERENCES latticeve.networks(id) ON DELETE SET NULL,
	min_members integer NOT NULL DEFAULT 1 CHECK (min_members >= 0),
	max_members integer NOT NULL DEFAULT 3 CHECK (max_members >= min_members),
	desired_members integer NOT NULL DEFAULT 1 CHECK (desired_members >= min_members AND desired_members <= max_members),
	cooldown_seconds integer NOT NULL DEFAULT 300 CHECK (cooldown_seconds >= 0),
	scale_up_cpu_percent integer NOT NULL DEFAULT 80 CHECK (scale_up_cpu_percent BETWEEN 1 AND 100),
	scale_down_cpu_percent integer NOT NULL DEFAULT 25 CHECK (scale_down_cpu_percent BETWEEN 0 AND 99),
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, name)
);

CREATE TABLE IF NOT EXISTS latticeve.isos (
	id uuid PRIMARY KEY,
	project_id uuid REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	url text NOT NULL CHECK (btrim(url) <> ''),
	os_type text NOT NULL DEFAULT 'linux',
	bootable boolean NOT NULL DEFAULT true,
	size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	state text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready', 'error', 'deleting', 'deleted')),
	attached_vm_id uuid REFERENCES latticeve.virtual_machines(id) ON DELETE SET NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS isos_scope_name_idx ON latticeve.isos (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), name) WHERE state <> 'deleted';
`
