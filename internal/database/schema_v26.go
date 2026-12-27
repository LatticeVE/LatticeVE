package database

const paritySchemaV26 = `
CREATE TABLE latticeve.ssh_keys (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	name text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 128),
	public_key text NOT NULL,
	fingerprint text NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, name)
);

CREATE INDEX ssh_keys_project_idx ON latticeve.ssh_keys (project_id, name);

CREATE TABLE latticeve.invites (
	id uuid PRIMARY KEY,
	scope text NOT NULL CHECK (scope IN ('account', 'project')),
	account_id uuid REFERENCES latticeve.accounts(id) ON DELETE CASCADE,
	project_id uuid REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	email text NOT NULL CHECK (btrim(email) <> '' AND length(email) <= 254),
	role text NOT NULL,
	token_hash bytea NOT NULL UNIQUE,
	invited_by_issuer text NOT NULL,
	invited_by_subject text NOT NULL,
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'accepted', 'revoked', 'expired')),
	expires_at timestamptz NOT NULL,
	accepted_by_issuer text NOT NULL DEFAULT '',
	accepted_by_subject text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	CHECK ((scope = 'account' AND account_id IS NOT NULL AND project_id IS NULL) OR (scope = 'project' AND project_id IS NOT NULL AND account_id IS NULL))
);

CREATE INDEX invites_project_idx ON latticeve.invites (project_id, state);
CREATE INDEX invites_account_idx ON latticeve.invites (account_id, state);
`
