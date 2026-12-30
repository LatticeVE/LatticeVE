package database

const hardeningSchemaV50 = `
-- Record the issuing CA fingerprint on host-agent certificates so retiring a CA
-- immediately revokes issued certificates and rejects live sessions.
ALTER TABLE latticeve.host_agent_certificates
	ADD COLUMN IF NOT EXISTS issuer_ca_fingerprint bytea
	CHECK (issuer_ca_fingerprint IS NULL OR octet_length(issuer_ca_fingerprint) = 32);

CREATE INDEX IF NOT EXISTS host_agent_certificates_issuer_ca_idx
	ON latticeve.host_agent_certificates (issuer_ca_fingerprint)
	WHERE revoked_at IS NULL AND issuer_ca_fingerprint IS NOT NULL;

-- Preserve audit events when a project is deleted instead of cascading them away.
DO $$
DECLARE
	fk_name text;
BEGIN
	FOR fk_name IN
		SELECT c.conname
		FROM pg_constraint c
		JOIN pg_class tbl ON tbl.oid = c.conrelid
		JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
		JOIN pg_class ref_tbl ON ref_tbl.oid = c.confrelid
		JOIN pg_namespace ref_ns ON ref_ns.oid = ref_tbl.relnamespace
		WHERE ns.nspname = 'latticeve'
			AND tbl.relname = 'events'
			AND ref_ns.nspname = 'latticeve'
			AND ref_tbl.relname = 'projects'
			AND c.contype = 'f'
	LOOP
		EXECUTE format('ALTER TABLE latticeve.events DROP CONSTRAINT %I', fk_name);
	END LOOP;
END $$;

ALTER TABLE latticeve.events
	ADD CONSTRAINT events_project_id_fkey
	FOREIGN KEY (project_id) REFERENCES latticeve.projects(id) ON DELETE SET NULL;
`
