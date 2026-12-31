package database

const multiarchSchemaV57 = `
ALTER TABLE latticeve.templates
	ADD COLUMN IF NOT EXISTS architecture text NOT NULL DEFAULT 'amd64';

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'templates_architecture_check'
			AND conrelid = 'latticeve.templates'::regclass
	) THEN
		ALTER TABLE latticeve.templates
			ADD CONSTRAINT templates_architecture_check CHECK (architecture IN ('amd64', 'arm64'));
	END IF;
END
$$;

DROP INDEX IF EXISTS latticeve.templates_official_k3s_version_idx;
CREATE UNIQUE INDEX IF NOT EXISTS templates_official_k3s_version_arch_idx
	ON latticeve.templates (k3s_version, format, architecture)
	WHERE official_k3s = true;

ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN IF NOT EXISTS architecture text NOT NULL DEFAULT 'amd64';

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'k3s_clusters_architecture_check'
			AND conrelid = 'latticeve.k3s_clusters'::regclass
	) THEN
		ALTER TABLE latticeve.k3s_clusters
			ADD CONSTRAINT k3s_clusters_architecture_check CHECK (architecture IN ('amd64', 'arm64'));
	END IF;
END
$$;

UPDATE latticeve.k3s_clusters kc
SET architecture = t.architecture
FROM latticeve.templates t
WHERE t.id = kc.template_id AND kc.architecture <> t.architecture;
`
