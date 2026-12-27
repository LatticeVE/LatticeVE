package database

const ssoSchemaV27 = `
CREATE TABLE latticeve.oidc_providers (
	id uuid PRIMARY KEY,
	name text NOT NULL UNIQUE CHECK (btrim(name) <> '' AND length(name) <= 128),
	display_name text NOT NULL DEFAULT '',
	preset text NOT NULL DEFAULT 'oidc' CHECK (preset IN ('oidc', 'keycloak', 'authentik', 'okta', 'google', 'azure')),
	issuer text NOT NULL CHECK (btrim(issuer) <> ''),
	client_id text NOT NULL CHECK (btrim(client_id) <> ''),
	client_secret_enc bytea NOT NULL,
	redirect_url text NOT NULL CHECK (btrim(redirect_url) <> ''),
	auth_url text NOT NULL DEFAULT '',
	token_url text NOT NULL DEFAULT '',
	jwks_url text NOT NULL DEFAULT '',
	scopes text NOT NULL DEFAULT 'openid profile email',
	enabled boolean NOT NULL DEFAULT true,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX oidc_providers_enabled_idx ON latticeve.oidc_providers (enabled, name);
`
