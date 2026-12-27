package database

const vpcSchemaV25 = `
CREATE TABLE latticeve.vpcs (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	name text NOT NULL,
	cidr inet NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 16 AND 28 AND cidr = network(cidr)),
	external_provider_network_id uuid,
	snat_ip inet CHECK (snat_ip IS NULL OR (family(snat_ip) = 4 AND masklen(snat_ip) = 32)),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	ovn_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (id, project_id),
	UNIQUE (id, project_id, zone_id),
	FOREIGN KEY (external_provider_network_id, zone_id) REFERENCES latticeve.provider_networks(id, zone_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vpcs_project_name_idx
	ON latticeve.vpcs (project_id, name)
	WHERE state <> 'deleting';

CREATE UNIQUE INDEX vpcs_ext_snat_ip_idx
	ON latticeve.vpcs (external_provider_network_id, snat_ip)
	WHERE snat_ip IS NOT NULL AND state <> 'deleting';

ALTER TABLE latticeve.networks
	ADD COLUMN vpc_id uuid;

ALTER TABLE latticeve.networks
	ADD CONSTRAINT networks_vpc_fkey
	FOREIGN KEY (vpc_id, project_id, zone_id) REFERENCES latticeve.vpcs(id, project_id, zone_id) ON DELETE RESTRICT;

CREATE INDEX networks_vpc_idx ON latticeve.networks (vpc_id) WHERE vpc_id IS NOT NULL;

CREATE TABLE latticeve.vpc_routes (
	id uuid PRIMARY KEY,
	vpc_id uuid NOT NULL,
	project_id uuid NOT NULL,
	destination_cidr inet NOT NULL CHECK (family(destination_cidr) = 4 AND destination_cidr = network(destination_cidr)),
	next_hop inet NOT NULL CHECK (family(next_hop) = 4 AND masklen(next_hop) = 32),
	created_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (vpc_id, destination_cidr),
	FOREIGN KEY (vpc_id, project_id) REFERENCES latticeve.vpcs(id, project_id) ON DELETE CASCADE
);

CREATE TABLE latticeve.vpc_peerings (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	name text NOT NULL,
	vpc_a_id uuid NOT NULL,
	vpc_b_id uuid NOT NULL,
	transit_cidr inet NOT NULL CHECK (family(transit_cidr) = 4 AND masklen(transit_cidr) = 30 AND transit_cidr = network(transit_cidr)),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	ovn_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	CHECK (vpc_a_id <> vpc_b_id),
	FOREIGN KEY (vpc_a_id, project_id, zone_id) REFERENCES latticeve.vpcs(id, project_id, zone_id) ON DELETE RESTRICT,
	FOREIGN KEY (vpc_b_id, project_id, zone_id) REFERENCES latticeve.vpcs(id, project_id, zone_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX vpc_peerings_project_name_idx
	ON latticeve.vpc_peerings (project_id, name)
	WHERE state <> 'deleting';

CREATE UNIQUE INDEX vpc_peerings_zone_transit_idx
	ON latticeve.vpc_peerings (zone_id, transit_cidr)
	WHERE state <> 'deleting';

CREATE TABLE latticeve.load_balancers (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	vpc_id uuid NOT NULL,
	name text NOT NULL,
	vip inet NOT NULL CHECK (family(vip) = 4 AND masklen(vip) = 32),
	protocol text NOT NULL CHECK (protocol IN ('tcp', 'udp')),
	vip_port integer NOT NULL CHECK (vip_port BETWEEN 1 AND 65535),
	backends jsonb NOT NULL DEFAULT '[]'::jsonb,
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	ovn_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	FOREIGN KEY (vpc_id, project_id, zone_id) REFERENCES latticeve.vpcs(id, project_id, zone_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX load_balancers_project_name_idx
	ON latticeve.load_balancers (project_id, name)
	WHERE state <> 'deleting';
`
