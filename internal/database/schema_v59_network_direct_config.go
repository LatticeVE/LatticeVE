package database

// networkDirectConfigSchemaV59 moves topology and IP/DHCP/RA configuration
// directly onto latticeve.networks and makes offering_id nullable so callers
// no longer need to create or reference a network_offerings row first.
// Existing networks are backfilled from their referenced network_offerings row.
const networkDirectConfigSchemaV59 = `
ALTER TABLE latticeve.networks
	ADD COLUMN IF NOT EXISTS topology text NOT NULL DEFAULT 'routed',
	ADD COLUMN IF NOT EXISTS ipv4_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS ipv6_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS dhcp4_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS dhcp6_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS ra_enabled boolean NOT NULL DEFAULT false;

UPDATE latticeve.networks n
SET topology = o.topology,
	ipv4_enabled = (n.ipv4_cidr IS NOT NULL),
	ipv6_enabled = (n.ipv6_prefix IS NOT NULL),
	dhcp4_enabled = (o.dhcp4_enabled AND n.ipv4_cidr IS NOT NULL),
	dhcp6_enabled = (o.dhcp6_enabled AND n.ipv6_prefix IS NOT NULL),
	ra_enabled = (o.ra_enabled AND n.ipv6_prefix IS NOT NULL)
FROM latticeve.network_offerings o
WHERE n.offering_id = o.id;

ALTER TABLE latticeve.networks
	ALTER COLUMN offering_id DROP NOT NULL;

ALTER TABLE latticeve.networks
	DROP CONSTRAINT IF EXISTS networks_topology_v59_check,
	ADD CONSTRAINT networks_topology_v59_check CHECK (topology IN ('l2', 'routed'));

ALTER TABLE latticeve.networks
	DROP CONSTRAINT IF EXISTS networks_dhcp_v59_check,
	ADD CONSTRAINT networks_dhcp_v59_check CHECK (
		(NOT dhcp4_enabled OR ipv4_cidr IS NOT NULL)
		AND (NOT dhcp6_enabled OR ipv6_prefix IS NOT NULL)
		AND (NOT ra_enabled OR ipv6_prefix IS NOT NULL)
	);
`
