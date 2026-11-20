package database

const authorizationAuditSchemaV6 = `
CREATE TABLE latticeve.authorization_audit (
	sequence_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	actor_id uuid NOT NULL REFERENCES latticeve.principals(id) ON DELETE RESTRICT,
	target_id uuid NOT NULL REFERENCES latticeve.principals(id) ON DELETE RESTRICT,
	scope_type text NOT NULL CHECK (scope_type IN ('account', 'project')),
	scope_id uuid NOT NULL,
	action text NOT NULL CHECK (action IN ('grant', 'revoke')),
	role text NOT NULL CHECK (role IN ('account_admin', 'account_reader', 'project_admin', 'project_operator', 'project_reader')),
	created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX authorization_audit_scope_idx ON latticeve.authorization_audit (scope_type, scope_id, sequence_id DESC);

CREATE FUNCTION latticeve.prevent_authorization_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION 'authorization audit records are immutable';
END;
$$;

CREATE TRIGGER authorization_audit_no_row_mutation
BEFORE UPDATE OR DELETE ON latticeve.authorization_audit
FOR EACH ROW EXECUTE FUNCTION latticeve.prevent_authorization_audit_mutation();

CREATE TRIGGER authorization_audit_no_truncate
BEFORE TRUNCATE ON latticeve.authorization_audit
FOR EACH STATEMENT EXECUTE FUNCTION latticeve.prevent_authorization_audit_mutation();
`
