package database

// nicIndexSchemaV61 assigns each network port a stable owner-relative NIC
// index so cloud-init eth0..eth7 mapping and host interface order do not
// depend on random UUID tie-breakers when ports are created in one transaction.
const nicIndexSchemaV61 = `
ALTER TABLE latticeve.network_ports
	ADD COLUMN IF NOT EXISTS nic_index integer NOT NULL DEFAULT 0
		CHECK (nic_index >= 0);

WITH ranked AS (
	SELECT id,
		row_number() OVER (
			PARTITION BY owner_type, owner_id
			ORDER BY created_at ASC, id ASC
		) - 1 AS idx
	FROM latticeve.network_ports
)
UPDATE latticeve.network_ports p
SET nic_index = r.idx
FROM ranked r
WHERE p.id = r.id;

CREATE INDEX IF NOT EXISTS network_ports_owner_nic_idx
	ON latticeve.network_ports (owner_type, owner_id, nic_index);
`
