package database

const hardeningSchemaV49 = `
-- Retain SNAT IP reservations while networks/VPCs are still deleting so a new
-- tenant cannot reuse an address before OVN confirms router/port teardown.
DROP INDEX IF EXISTS latticeve.networks_ext_snat_ip_idx;
CREATE UNIQUE INDEX networks_ext_snat_ip_idx
	ON latticeve.networks (external_provider_network_id, snat_ip)
	WHERE snat_ip IS NOT NULL;

DROP INDEX IF EXISTS latticeve.vpcs_ext_snat_ip_idx;
CREATE UNIQUE INDEX vpcs_ext_snat_ip_idx
	ON latticeve.vpcs (external_provider_network_id, snat_ip)
	WHERE snat_ip IS NOT NULL;

-- Track desired/observed reconciliation state for port forwarding rules so OVN
-- owns their dataplane lifecycle before reporting ready.
ALTER TABLE latticeve.port_forwarding_rules
	ALTER COLUMN state SET DEFAULT 'pending',
	ADD COLUMN IF NOT EXISTS desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	ADD COLUMN IF NOT EXISTS observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	ADD COLUMN IF NOT EXISTS ovn_error text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
`
