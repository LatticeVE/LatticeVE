package database

const advancedNetSchemaV32 = `
CREATE TABLE IF NOT EXISTS latticeve.port_forwarding_rules (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	floating_ip_id uuid NOT NULL REFERENCES latticeve.floating_ips(id) ON DELETE CASCADE,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	protocol text NOT NULL CHECK (protocol IN ('tcp', 'udp')),
	public_port integer NOT NULL CHECK (public_port BETWEEN 1 AND 65535),
	target_ip inet NOT NULL CHECK (family(target_ip) = 4 AND masklen(target_ip) = 32),
	private_port integer NOT NULL CHECK (private_port BETWEEN 1 AND 65535),
	state text NOT NULL DEFAULT 'ready' CHECK (state IN ('pending', 'ready', 'error', 'deleting')),
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS port_forwarding_unique_port_idx ON latticeve.port_forwarding_rules (floating_ip_id, protocol, public_port) WHERE state <> 'deleting';

CREATE TABLE IF NOT EXISTS latticeve.vpn_tunnels (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	vpc_id uuid NOT NULL,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	protocol text NOT NULL DEFAULT 'ipsec' CHECK (protocol IN ('ipsec', 'wireguard')),
	peer_gateway_ip inet NOT NULL CHECK (family(peer_gateway_ip) = 4 AND masklen(peer_gateway_ip) = 32),
	peer_cidr cidr NOT NULL CHECK (family(peer_cidr) = 4),
	ike_policy text NOT NULL DEFAULT 'aes256-sha256-modp2048',
	esp_policy text NOT NULL DEFAULT 'aes256-sha256',
	psk_hash bytea,
	state text NOT NULL DEFAULT 'ready' CHECK (state IN ('pending', 'ready', 'down', 'error', 'deleting')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	FOREIGN KEY (vpc_id, project_id) REFERENCES latticeve.vpcs(id, project_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS vpn_tunnels_project_name_idx ON latticeve.vpn_tunnels (project_id, name) WHERE state <> 'deleting';

CREATE TABLE IF NOT EXISTS latticeve.bgp_peers (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	vpc_id uuid NOT NULL,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	local_asn bigint NOT NULL CHECK (local_asn BETWEEN 1 AND 4294967295),
	peer_asn bigint NOT NULL CHECK (peer_asn BETWEEN 1 AND 4294967295),
	peer_ip inet NOT NULL CHECK (family(peer_ip) = 4 AND masklen(peer_ip) = 32),
	hold_time_seconds integer NOT NULL DEFAULT 90 CHECK (hold_time_seconds BETWEEN 3 AND 65535),
	advertise_subnets boolean NOT NULL DEFAULT true,
	state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled', 'deleting')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	FOREIGN KEY (vpc_id, project_id) REFERENCES latticeve.vpcs(id, project_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS bgp_peers_vpc_ip_idx ON latticeve.bgp_peers (vpc_id, peer_ip) WHERE state <> 'deleting';

CREATE TABLE IF NOT EXISTS latticeve.usage_records (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	resource_type text NOT NULL,
	metric text NOT NULL,
	quantity bigint NOT NULL CHECK (quantity >= 0),
	unit text NOT NULL,
	period_start timestamptz NOT NULL,
	period_end timestamptz NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS usage_records_project_created_idx ON latticeve.usage_records (project_id, created_at DESC);
`
