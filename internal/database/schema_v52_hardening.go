package database

const hardeningSchemaV52 = `
-- Backfill legacy NULL-issuer host certificates only when there is a sole active
-- CA and no retiring/retired CAs (otherwise attribution is ambiguous).
UPDATE latticeve.host_agent_certificates
SET issuer_ca_fingerprint = (
	SELECT fingerprint FROM latticeve.installation_ca_certificates
	WHERE state = 'active' LIMIT 1
)
WHERE issuer_ca_fingerprint IS NULL
	AND (SELECT count(*) FROM latticeve.installation_ca_certificates WHERE state = 'active') = 1
	AND NOT EXISTS (
		SELECT 1 FROM latticeve.installation_ca_certificates
		WHERE state IN ('retiring', 'retired')
	);

-- Revoke any remaining unattributed legacy certificates once a CA is retiring or retired.
UPDATE latticeve.host_agent_certificates
SET revoked_at = clock_timestamp()
WHERE issuer_ca_fingerprint IS NULL
	AND revoked_at IS NULL
	AND EXISTS (
		SELECT 1 FROM latticeve.installation_ca_certificates
		WHERE state IN ('retiring', 'retired')
	);

-- Scrub legacy plaintext cloud_init_user_data from historical VM job requests.
UPDATE latticeve.jobs
SET request = request - 'cloud_init_user_data'
WHERE resource_type = 'vm' AND request ? 'cloud_init_user_data';

-- Move any previously created default SG egress allow-all rules from 100/101
-- into the reserved 2/3 priority band so user rules (>= 4) can override them.
UPDATE latticeve.security_group_rules r
SET priority = 2
FROM latticeve.security_groups sg
WHERE r.security_group_id = sg.id
	AND sg.name = 'default'
	AND r.direction = 'egress'
	AND r.priority = 100
	AND r.action = 'allow'
	AND r.protocol = 'any'
	AND r.remote_cidr = '0.0.0.0/0'::cidr
	AND NOT EXISTS (
		SELECT 1 FROM latticeve.security_group_rules e
		WHERE e.security_group_id = r.security_group_id AND e.direction = 'egress' AND e.priority = 2
	);

UPDATE latticeve.security_group_rules r
SET priority = 3
FROM latticeve.security_groups sg
WHERE r.security_group_id = sg.id
	AND sg.name = 'default'
	AND r.direction = 'egress'
	AND r.priority = 101
	AND r.action = 'allow'
	AND r.protocol = 'any'
	AND r.remote_cidr = '::/0'::cidr
	AND NOT EXISTS (
		SELECT 1 FROM latticeve.security_group_rules e
		WHERE e.security_group_id = r.security_group_id AND e.direction = 'egress' AND e.priority = 3
	);

UPDATE latticeve.security_groups
SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
WHERE name = 'default' AND state <> 'deleting';

-- Force reconciliation of all pre-existing ports so mandatory default-deny
-- fallback ACLs are installed on every port after upgrade.
UPDATE latticeve.network_ports
SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
WHERE state <> 'deleting';
`
