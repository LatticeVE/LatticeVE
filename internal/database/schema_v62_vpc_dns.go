package database

// vpcDNSSchemaV62 adds custom VPC DNS records managed in OVN's native DNS table.
const vpcDNSSchemaV62 = `
CREATE TABLE IF NOT EXISTS latticeve.vpc_dns_records (
	id uuid PRIMARY KEY,
	vpc_id uuid NOT NULL REFERENCES latticeve.vpcs(id) ON DELETE CASCADE,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	hostname text NOT NULL CHECK (char_length(hostname) BETWEEN 1 AND 253),
	ip_addresses text[] NOT NULL CHECK (cardinality(ip_addresses) >= 1),
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	UNIQUE (vpc_id, hostname)
);

CREATE INDEX IF NOT EXISTS idx_vpc_dns_records_project_vpc
	ON latticeve.vpc_dns_records (project_id, vpc_id);
`
