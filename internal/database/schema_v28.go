package database

const localAccessSchemaV28 = `
CREATE TABLE latticeve.local_access (
	singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
	-- Preserve the completion marker even if the principal is deleted.
	local_principal_id uuid,
	code_hash bytea CHECK (octet_length(code_hash) = 32),
	code_expires_at timestamptz,
	CHECK ((code_hash IS NULL) = (code_expires_at IS NULL))
);

INSERT INTO latticeve.local_access (singleton) VALUES (true);
`
