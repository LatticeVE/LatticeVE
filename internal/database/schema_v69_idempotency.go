package database

// apiIdempotencySchemaV69 adds durable storage for optional API Idempotency-Key
// handling on expensive asynchronous/state-changing POST endpoints.
const apiIdempotencySchemaV69 = `
CREATE TABLE IF NOT EXISTS latticeve.api_idempotency_keys (
	scope_key text NOT NULL,
	idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
	request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
	status_code integer,
	response_body bytea,
	created_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL,
	PRIMARY KEY (scope_key, idempotency_key)
);

CREATE INDEX IF NOT EXISTS api_idempotency_keys_expires_idx ON latticeve.api_idempotency_keys (expires_at);
`
