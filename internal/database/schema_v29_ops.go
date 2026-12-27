package database

const opsSchemaV29 = `
CREATE TABLE IF NOT EXISTS latticeve.events (
	id uuid PRIMARY KEY,
	project_id uuid REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	actor_issuer text NOT NULL,
	actor_subject text NOT NULL,
	category text NOT NULL,
	action text NOT NULL,
	resource_type text NOT NULL,
	resource_id text NOT NULL DEFAULT '',
	level text NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'warning', 'error')),
	message text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS events_created_idx ON latticeve.events (created_at DESC);
CREATE INDEX IF NOT EXISTS events_project_created_idx ON latticeve.events (project_id, created_at DESC);

CREATE TABLE IF NOT EXISTS latticeve.alerts (
	id uuid PRIMARY KEY,
	zone_id uuid REFERENCES latticeve.zones(id) ON DELETE CASCADE,
	severity text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
	category text NOT NULL,
	title text NOT NULL,
	message text NOT NULL DEFAULT '',
	resource_type text NOT NULL DEFAULT '',
	resource_id text NOT NULL DEFAULT '',
	state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
	acknowledged_by text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS alerts_state_created_idx ON latticeve.alerts (state, created_at DESC);

CREATE TABLE IF NOT EXISTS latticeve.api_keys (
	id uuid PRIMARY KEY,
	name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 128),
	key_prefix text NOT NULL,
	secret_hash bytea NOT NULL UNIQUE,
	issuer text NOT NULL,
	subject text NOT NULL,
	principal_type text NOT NULL DEFAULT 'service' CHECK (principal_type IN ('user', 'service')),
	state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
	expires_at timestamptz,
	last_used_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS api_keys_owner_idx ON latticeve.api_keys (issuer, subject, created_at DESC);
`
