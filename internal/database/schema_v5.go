package database

const networkingSchemaV5 = `
CREATE TABLE latticeve.network_offerings (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	topology text NOT NULL CHECK (topology IN ('l2', 'routed')),
	ipv4_enabled boolean NOT NULL DEFAULT true,
	ipv6_enabled boolean NOT NULL DEFAULT false,
	dhcp4_enabled boolean NOT NULL DEFAULT true,
	dhcp6_enabled boolean NOT NULL DEFAULT false,
	ra_enabled boolean NOT NULL DEFAULT false,
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	CHECK (ipv4_enabled OR ipv6_enabled),
	CHECK (NOT dhcp4_enabled OR ipv4_enabled),
	CHECK (NOT dhcp6_enabled OR ipv6_enabled),
	CHECK (NOT ra_enabled OR ipv6_enabled)
);

CREATE TABLE latticeve.provider_networks (
	id uuid PRIMARY KEY,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	physical_network text NOT NULL CHECK (length(physical_network) BETWEEN 1 AND 128),
	vlan_id smallint NOT NULL CHECK (vlan_id BETWEEN 0 AND 4094),
	mtu integer NOT NULL CHECK (mtu BETWEEN 576 AND 9216),
	ipv4_cidr cidr,
	ipv4_gateway inet,
	ipv4_allocation_start inet,
	ipv4_allocation_end inet,
	ipv6_prefix cidr,
	ipv6_gateway inet,
	state text NOT NULL DEFAULT 'disabled' CHECK (state IN ('enabled', 'disabled', 'error')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (zone_id, physical_network, vlan_id),
	UNIQUE (id, zone_id),
	CHECK (ipv4_cidr IS NOT NULL OR ipv6_prefix IS NOT NULL),
	CHECK (ipv4_gateway IS NULL OR (ipv4_cidr IS NOT NULL AND family(ipv4_gateway) = 4 AND ipv4_gateway <<= ipv4_cidr)),
	CHECK ((ipv4_allocation_start IS NULL) = (ipv4_allocation_end IS NULL)),
	CHECK (ipv4_allocation_start IS NULL OR (ipv4_cidr IS NOT NULL AND family(ipv4_allocation_start) = 4 AND family(ipv4_allocation_end) = 4 AND ipv4_allocation_start <<= ipv4_cidr AND ipv4_allocation_end <<= ipv4_cidr AND ipv4_allocation_start <= ipv4_allocation_end)),
	CHECK (ipv6_prefix IS NULL OR (family(ipv6_prefix) = 6 AND masklen(ipv6_prefix) = 64)),
	CHECK (ipv6_gateway IS NULL OR (ipv6_prefix IS NOT NULL AND family(ipv6_gateway) = 6 AND ipv6_gateway <<= ipv6_prefix))
);

CREATE TABLE latticeve.networks (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	zone_id uuid NOT NULL REFERENCES latticeve.zones(id) ON DELETE RESTRICT,
	offering_id uuid NOT NULL REFERENCES latticeve.network_offerings(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	ipv4_cidr cidr,
	ipv4_gateway inet,
	ipv6_prefix cidr,
	ipv6_gateway inet,
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (id, project_id),
	UNIQUE (id, zone_id, project_id),
	UNIQUE (project_id, name),
	CHECK (ipv4_cidr IS NOT NULL OR ipv6_prefix IS NOT NULL),
	CHECK (ipv4_gateway IS NULL OR (ipv4_cidr IS NOT NULL AND family(ipv4_gateway) = 4 AND ipv4_gateway <<= ipv4_cidr)),
	CHECK (ipv6_prefix IS NULL OR (family(ipv6_prefix) = 6 AND masklen(ipv6_prefix) = 64)),
	CHECK (ipv6_gateway IS NULL OR (ipv6_prefix IS NOT NULL AND family(ipv6_gateway) = 6 AND ipv6_gateway <<= ipv6_prefix))
);

CREATE TABLE latticeve.network_ports (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	network_id uuid NOT NULL,
	owner_type text NOT NULL CHECK (owner_type IN ('vm', 'k3s_node', 'load_balancer')),
	owner_id uuid NOT NULL,
	mac_address macaddr NOT NULL,
	host_id uuid REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (id, network_id, project_id),
	UNIQUE (id, project_id),
	UNIQUE (network_id, mac_address),
	FOREIGN KEY (network_id, project_id) REFERENCES latticeve.networks(id, project_id) ON DELETE RESTRICT
);

CREATE TABLE latticeve.network_provider_bindings (
	network_id uuid PRIMARY KEY,
	zone_id uuid NOT NULL,
	project_id uuid NOT NULL,
	provider_network_id uuid NOT NULL REFERENCES latticeve.provider_networks(id) ON DELETE RESTRICT,
	created_at timestamptz NOT NULL DEFAULT now(),
	FOREIGN KEY (network_id, zone_id, project_id) REFERENCES latticeve.networks(id, zone_id, project_id) ON DELETE CASCADE,
	FOREIGN KEY (provider_network_id, zone_id) REFERENCES latticeve.provider_networks(id, zone_id) ON DELETE RESTRICT
);

CREATE TABLE latticeve.ip_allocations (
	network_id uuid NOT NULL,
	project_id uuid NOT NULL,
	port_id uuid NOT NULL,
	address inet NOT NULL CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
	allocation_type text NOT NULL CHECK (allocation_type = 'private'),
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (network_id, address),
	UNIQUE (port_id, address),
	FOREIGN KEY (port_id, network_id, project_id) REFERENCES latticeve.network_ports(id, network_id, project_id) ON DELETE CASCADE
);

CREATE TABLE latticeve.security_groups (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	description text NOT NULL DEFAULT '',
	state text NOT NULL DEFAULT 'enabled' CHECK (state IN ('enabled', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, name),
	UNIQUE (id, project_id)
);

CREATE TABLE latticeve.security_group_rules (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL,
	security_group_id uuid NOT NULL,
	direction text NOT NULL CHECK (direction IN ('ingress', 'egress')),
	priority integer NOT NULL CHECK (priority >= 0),
	action text NOT NULL CHECK (action IN ('allow', 'deny')),
	protocol text NOT NULL CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp', 'icmpv6')),
	remote_cidr cidr NOT NULL,
	port_start integer,
	port_end integer,
	created_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (security_group_id, direction, priority),
	CHECK ((protocol IN ('tcp', 'udp') AND port_start IS NOT NULL AND port_end IS NOT NULL AND port_start BETWEEN 1 AND 65535 AND port_end BETWEEN port_start AND 65535) OR (protocol NOT IN ('tcp', 'udp') AND port_start IS NULL AND port_end IS NULL)),
	FOREIGN KEY (security_group_id, project_id) REFERENCES latticeve.security_groups(id, project_id) ON DELETE CASCADE
);

CREATE TABLE latticeve.port_security_groups (
	port_id uuid NOT NULL,
	security_group_id uuid NOT NULL,
	project_id uuid NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (port_id, security_group_id),
	FOREIGN KEY (port_id, project_id) REFERENCES latticeve.network_ports(id, project_id) ON DELETE CASCADE,
	FOREIGN KEY (security_group_id, project_id) REFERENCES latticeve.security_groups(id, project_id) ON DELETE CASCADE
);

CREATE INDEX networks_project_state_idx ON latticeve.networks (project_id, state);
CREATE INDEX ports_network_state_idx ON latticeve.network_ports (network_id, state);
CREATE INDEX ports_owner_idx ON latticeve.network_ports (owner_type, owner_id);
CREATE INDEX ip_allocations_project_idx ON latticeve.ip_allocations (project_id, port_id);
CREATE INDEX security_groups_project_idx ON latticeve.security_groups (project_id);
CREATE INDEX port_security_groups_group_idx ON latticeve.port_security_groups (security_group_id, port_id);
`
