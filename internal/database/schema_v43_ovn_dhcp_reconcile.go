package database

const ovnDHCPReconcileSchemaV43 = `
UPDATE latticeve.networks n
SET desired_generation = n.desired_generation + 1,
	updated_at = clock_timestamp()
FROM latticeve.network_offerings o
WHERE o.id = n.offering_id
	AND n.state <> 'deleting'
	AND n.observed_generation = n.desired_generation
	AND (
		(o.dhcp4_enabled AND n.ipv4_cidr IS NOT NULL)
		OR ((o.dhcp6_enabled OR o.ra_enabled) AND n.ipv6_prefix IS NOT NULL)
	);

UPDATE latticeve.network_ports p
SET desired_generation = p.desired_generation + 1,
	updated_at = clock_timestamp()
FROM latticeve.networks n
JOIN latticeve.network_offerings o ON o.id = n.offering_id
WHERE n.id = p.network_id
	AND p.state <> 'deleting'
	AND p.observed_generation = p.desired_generation
	AND (
		(o.dhcp4_enabled AND n.ipv4_cidr IS NOT NULL)
		OR ((o.dhcp6_enabled OR o.ra_enabled) AND n.ipv6_prefix IS NOT NULL)
	);
`
