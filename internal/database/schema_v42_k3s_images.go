package database

const k3sImageCatalogSchemaV42 = `
ALTER TABLE latticeve.templates
	ADD COLUMN IF NOT EXISTS official_k3s boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS k3s_version text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS kernel_version text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS kernel_url text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS kernel_sha256 text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS cilium_version text NOT NULL DEFAULT '';

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'templates_official_k3s_check'
			AND conrelid = 'latticeve.templates'::regclass
	) THEN
		ALTER TABLE latticeve.templates
			ADD CONSTRAINT templates_official_k3s_check CHECK (
				official_k3s = false OR (
					project_id IS NULL
					AND format = 'firecracker_ext4'
					AND k3s_version <> ''
				)
			);
	END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS templates_official_k3s_version_idx
	ON latticeve.templates (k3s_version, format)
	WHERE official_k3s = true;
`
