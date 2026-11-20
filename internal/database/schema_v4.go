package database

const authorizationSchemaV4 = `
CREATE TABLE latticeve.principals (
	id uuid PRIMARY KEY,
	issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
	subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
	principal_type text NOT NULL CHECK (principal_type IN ('user', 'service')),
	display_name text NOT NULL DEFAULT '',
	email text NOT NULL DEFAULT '',
	state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (issuer, subject)
);

CREATE TABLE latticeve.system_role_bindings (
	principal_id uuid NOT NULL REFERENCES latticeve.principals(id) ON DELETE CASCADE,
	role text NOT NULL CHECK (role IN ('system_admin', 'system_reader')),
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (principal_id, role)
);

CREATE TABLE latticeve.account_role_bindings (
	account_id uuid NOT NULL REFERENCES latticeve.accounts(id) ON DELETE CASCADE,
	principal_id uuid NOT NULL REFERENCES latticeve.principals(id) ON DELETE CASCADE,
	role text NOT NULL CHECK (role IN ('account_admin', 'account_reader')),
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (account_id, principal_id)
);

CREATE TABLE latticeve.project_role_bindings (
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	principal_id uuid NOT NULL REFERENCES latticeve.principals(id) ON DELETE CASCADE,
	role text NOT NULL CHECK (role IN ('project_admin', 'project_operator', 'project_reader')),
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (project_id, principal_id)
);

CREATE INDEX principals_state_idx ON latticeve.principals (state);
CREATE INDEX account_roles_principal_idx ON latticeve.account_role_bindings (principal_id, account_id);
CREATE INDEX project_roles_principal_idx ON latticeve.project_role_bindings (principal_id, project_id);
`
