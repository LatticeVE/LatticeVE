package database

const localUsersSchemaV53 = `
CREATE TABLE IF NOT EXISTS latticeve.local_users (
	id uuid PRIMARY KEY,
	principal_id uuid NOT NULL UNIQUE REFERENCES latticeve.principals(id) ON DELETE RESTRICT,
	username text NOT NULL CHECK (length(username) BETWEEN 2 AND 64),
	email text NOT NULL DEFAULT '' CHECK (length(email) <= 320),
	display_name text NOT NULL DEFAULT '' CHECK (length(display_name) <= 128),
	password_hash text NOT NULL CHECK (length(password_hash) BETWEEN 32 AND 512),
	must_change_password boolean NOT NULL DEFAULT false,
	failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
	locked_until timestamptz,
	password_updated_at timestamptz NOT NULL DEFAULT now(),
	last_login_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS local_users_username_lower_idx
	ON latticeve.local_users (lower(username));
`
