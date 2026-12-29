package database

const observabilitySchemaV46 = `
CREATE TABLE IF NOT EXISTS latticeve.alert_webhooks (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
	url text NOT NULL CHECK (length(url) BETWEEN 8 AND 2048),
	secret_ciphertext bytea,
	min_severity text NOT NULL DEFAULT 'warning' CHECK (min_severity IN ('info', 'warning', 'critical')),
	categories text[] NOT NULL DEFAULT '{}',
	enabled boolean NOT NULL DEFAULT true,
	last_status_code integer,
	last_error text NOT NULL DEFAULT '',
	last_delivered_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
`
