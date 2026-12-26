package database

const controlPlaneOpsSchemaV18 = `
CREATE TABLE latticeve.controller_leases (
	lease_name text PRIMARY KEY CHECK (length(lease_name) BETWEEN 1 AND 128),
	holder_id text NOT NULL CHECK (length(holder_id) BETWEEN 1 AND 256),
	fencing_token bigint NOT NULL DEFAULT 1 CHECK (fencing_token > 0),
	lease_until timestamptz NOT NULL,
	acquired_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE latticeve.installation_ca_certificates (
	fingerprint bytea PRIMARY KEY CHECK (octet_length(fingerprint) = 32),
	certificate_pem text NOT NULL CHECK (length(certificate_pem) BETWEEN 1 AND 32768),
	state text NOT NULL CHECK (state IN ('staged', 'active', 'retiring', 'retired')),
	not_after timestamptz NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX installation_ca_single_active_idx
	ON latticeve.installation_ca_certificates ((true)) WHERE state = 'active';
`
