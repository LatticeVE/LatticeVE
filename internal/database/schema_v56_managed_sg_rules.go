package database

const managedSGRulesSchemaV56 = `
ALTER TABLE latticeve.security_group_rules
	ADD COLUMN IF NOT EXISTS managed boolean NOT NULL DEFAULT false;

-- Mark controller-generated default SG egress rules as managed.
UPDATE latticeve.security_group_rules r
SET managed = true
FROM latticeve.security_groups sg
WHERE sg.id = r.security_group_id
	AND sg.name = 'default'
	AND r.direction = 'egress'
	AND r.action = 'allow'
	AND r.protocol = 'any'
	AND (
		(r.priority = 2 AND r.remote_cidr = '0.0.0.0/0'::cidr)
		OR (r.priority = 3 AND r.remote_cidr = '::/0'::cidr)
	);

-- Mark controller-generated K3s managed SG ingress rules as managed.
-- Legacy user-created rules in priorities 10-13 that do not match the generated
-- K3s API/intra-network rules remain managed = false so operators can delete them.
UPDATE latticeve.security_group_rules r
SET managed = true
FROM latticeve.security_groups sg
JOIN latticeve.k3s_clusters c
	ON c.project_id = sg.project_id
	AND 'k3s-' || lower(left(c.id::text, 8)) = sg.name
JOIN latticeve.networks n ON n.id = c.network_id
LEFT JOIN latticeve.vpcs v ON v.id = n.vpc_id
WHERE sg.id = r.security_group_id
	AND r.direction = 'ingress'
	AND r.action = 'allow'
	AND (
		(r.priority = 10 AND r.protocol = 'tcp' AND r.port_start = 6443 AND r.port_end = 6443 AND r.remote_cidr = '0.0.0.0/0'::cidr)
		OR (r.priority = 11 AND r.protocol = 'tcp' AND r.port_start = 6443 AND r.port_end = 6443 AND r.remote_cidr = '::/0'::cidr)
		OR (r.priority = 12 AND r.protocol = 'any' AND coalesce(v.cidr::cidr, n.ipv4_cidr) IS NOT NULL AND r.remote_cidr = coalesce(v.cidr::cidr, n.ipv4_cidr))
		OR (r.priority = 13 AND r.protocol = 'any' AND n.ipv6_prefix IS NOT NULL AND r.remote_cidr = n.ipv6_prefix)
	);
`
