package database

const authSessionsSchemaV16 = `
CREATE TABLE latticeve.oidc_auth_states (
	state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
	provider_name text NOT NULL CHECK (length(provider_name) BETWEEN 1 AND 128),
	issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
	nonce text NOT NULL CHECK (length(nonce) BETWEEN 16 AND 256),
	code_verifier text NOT NULL CHECK (length(code_verifier) BETWEEN 43 AND 128),
	redirect_path text NOT NULL DEFAULT '/' CHECK (length(redirect_path) BETWEEN 1 AND 1024),
	expires_at timestamptz NOT NULL,
	consumed_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX oidc_auth_states_active_idx ON latticeve.oidc_auth_states (expires_at) WHERE consumed_at IS NULL;

CREATE TABLE latticeve.browser_sessions (
	token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
	issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
	subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
	principal_type text NOT NULL CHECK (principal_type IN ('user', 'service')),
	csrf_token text NOT NULL CHECK (length(csrf_token) BETWEEN 32 AND 128),
	expires_at timestamptz NOT NULL,
	revoked_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX browser_sessions_active_idx ON latticeve.browser_sessions (expires_at) WHERE revoked_at IS NULL;
`
