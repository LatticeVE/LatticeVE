package database

const installationIdentitySchemaV10 = `
CREATE TABLE latticeve.installation_identity (
	singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
	cluster_id uuid NOT NULL UNIQUE,
	host_agent_ca_fingerprint bytea CHECK (host_agent_ca_fingerprint IS NULL OR octet_length(host_agent_ca_fingerprint) = 32),
	created_at timestamptz NOT NULL DEFAULT now()
);
`
