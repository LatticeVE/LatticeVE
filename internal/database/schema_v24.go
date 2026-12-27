package database

const hardMultiTenancySchemaV24 = `
ALTER TABLE latticeve.security_groups
	DROP CONSTRAINT IF EXISTS security_groups_state_check;

ALTER TABLE latticeve.security_groups
	ADD CONSTRAINT security_groups_state_check CHECK (state IN ('enabled', 'disabled', 'deleting'));

ALTER TABLE latticeve.networks
	ADD COLUMN external_provider_network_id uuid,
	ADD COLUMN snat_ip inet CHECK (snat_ip IS NULL OR (family(snat_ip) = 4 AND masklen(snat_ip) = 32));

ALTER TABLE latticeve.networks
	ADD CONSTRAINT networks_ext_provider_fkey
	FOREIGN KEY (external_provider_network_id, zone_id) REFERENCES latticeve.provider_networks(id, zone_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX networks_ext_snat_ip_idx
	ON latticeve.networks (external_provider_network_id, snat_ip)
	WHERE snat_ip IS NOT NULL AND state <> 'deleting';

CREATE TABLE latticeve.floating_ips (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	provider_network_id uuid NOT NULL,
	network_id uuid,
	address inet NOT NULL CHECK (family(address) = 4 AND masklen(address) = 32),
	port_id uuid UNIQUE,
	fixed_ip inet CHECK (fixed_ip IS NULL OR (family(fixed_ip) = 4 AND masklen(fixed_ip) = 32)),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	ovn_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (provider_network_id, address),
	FOREIGN KEY (provider_network_id, zone_id) REFERENCES latticeve.provider_networks(id, zone_id) ON DELETE RESTRICT,
	FOREIGN KEY (port_id, project_id) REFERENCES latticeve.network_ports(id, project_id) ON DELETE RESTRICT
);

CREATE INDEX floating_ips_project_idx ON latticeve.floating_ips (project_id, state);

ALTER TABLE latticeve.templates
	ADD COLUMN project_id uuid REFERENCES latticeve.projects(id) ON DELETE RESTRICT;

ALTER TABLE latticeve.templates
	DROP CONSTRAINT IF EXISTS templates_name_key;

CREATE UNIQUE INDEX templates_global_name_idx ON latticeve.templates (name) WHERE project_id IS NULL;
CREATE UNIQUE INDEX templates_project_name_idx ON latticeve.templates (project_id, name) WHERE project_id IS NOT NULL;

ALTER TABLE latticeve.vm_offerings
	ADD COLUMN project_id uuid REFERENCES latticeve.projects(id) ON DELETE RESTRICT;

ALTER TABLE latticeve.vm_offerings
	DROP CONSTRAINT IF EXISTS vm_offerings_name_key;

CREATE UNIQUE INDEX vm_offerings_global_name_idx ON latticeve.vm_offerings (name) WHERE project_id IS NULL;
CREATE UNIQUE INDEX vm_offerings_project_name_idx ON latticeve.vm_offerings (project_id, name) WHERE project_id IS NOT NULL;

ALTER TABLE latticeve.network_offerings
	ADD COLUMN project_id uuid REFERENCES latticeve.projects(id) ON DELETE RESTRICT;

ALTER TABLE latticeve.network_offerings
	DROP CONSTRAINT IF EXISTS network_offerings_name_key;

CREATE UNIQUE INDEX network_offerings_global_name_idx ON latticeve.network_offerings (name) WHERE project_id IS NULL;
CREATE UNIQUE INDEX network_offerings_project_name_idx ON latticeve.network_offerings (project_id, name) WHERE project_id IS NOT NULL;
`
