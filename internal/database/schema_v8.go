package database

const hostEnrollmentSchemaV8 = `
CREATE TABLE latticeve.host_enrollment_tokens (
	id uuid PRIMARY KEY,
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE CASCADE,
	token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
	expires_at timestamptz NOT NULL,
	consumed_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX host_enrollment_active_idx ON latticeve.host_enrollment_tokens (host_id, expires_at)
	WHERE consumed_at IS NULL;

CREATE TABLE latticeve.host_agent_certificates (
	fingerprint bytea PRIMARY KEY CHECK (octet_length(fingerprint) = 32),
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE RESTRICT,
	serial_number text NOT NULL UNIQUE,
	not_after timestamptz NOT NULL,
	revoked_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX host_agent_certificates_host_idx ON latticeve.host_agent_certificates (host_id, not_after DESC)
	WHERE revoked_at IS NULL;
`
