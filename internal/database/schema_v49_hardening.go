package database

const hardeningSchemaV49 = `
-- Deduplicate any stale deleting rows created before SNAT reservation retention
-- so creating unconditional unique indexes succeeds on upgraded installations.
UPDATE latticeve.networks n
SET snat_ip = NULL
WHERE n.state = 'deleting' AND n.snat_ip IS NOT NULL
	AND EXISTS (
		SELECT 1 FROM latticeve.networks other
		WHERE other.external_provider_network_id = n.external_provider_network_id
			AND other.snat_ip = n.snat_ip
			AND other.id <> n.id
			AND (other.state <> 'deleting' OR other.id > n.id)
	);

UPDATE latticeve.vpcs v
SET snat_ip = NULL
WHERE v.state = 'deleting' AND v.snat_ip IS NOT NULL
	AND EXISTS (
		SELECT 1 FROM latticeve.vpcs other
		WHERE other.external_provider_network_id = v.external_provider_network_id
			AND other.snat_ip = v.snat_ip
			AND other.id <> v.id
			AND (other.state <> 'deleting' OR other.id > v.id)
	);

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
