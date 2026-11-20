package database

const vmSchemaV7 = `
CREATE TABLE latticeve.virtual_machines (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	template_id uuid NOT NULL REFERENCES latticeve.templates(id) ON DELETE RESTRICT,
	offering_id uuid NOT NULL REFERENCES latticeve.vm_offerings(id) ON DELETE RESTRICT,
	state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'provisioning', 'running', 'stopped', 'error', 'deleting', 'deleted')),
	cpus integer NOT NULL CHECK (cpus > 0),
	memory_bytes bigint NOT NULL CHECK (memory_bytes > 0),
	root_disk_bytes bigint NOT NULL CHECK (root_disk_bytes > 0),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX virtual_machines_project_name_idx ON latticeve.virtual_machines (project_id, name) WHERE state <> 'deleted';
CREATE INDEX virtual_machines_project_state_idx ON latticeve.virtual_machines (project_id, state);
`
