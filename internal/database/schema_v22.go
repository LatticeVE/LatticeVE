package database

const firecrackerK3sSchemaV22 = `
ALTER TABLE latticeve.templates
	ADD COLUMN format text NOT NULL DEFAULT 'raw' CHECK (format IN ('raw', 'firecracker_ext4'));

ALTER TABLE latticeve.virtual_machines
	ADD COLUMN runtime text NOT NULL DEFAULT 'libvirt' CHECK (runtime IN ('libvirt', 'firecracker')),
	ADD COLUMN mmds_json text NOT NULL DEFAULT '',
	ADD COLUMN boot_args text NOT NULL DEFAULT '';

ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN runtime text NOT NULL DEFAULT 'libvirt' CHECK (runtime IN ('libvirt', 'firecracker')),
	ADD COLUMN callback_token text NOT NULL DEFAULT '',
	ADD COLUMN callback_token_hash bytea CHECK (callback_token_hash IS NULL OR octet_length(callback_token_hash) = 32),
	ADD COLUMN kubeconfig_yaml text NOT NULL DEFAULT '',
	ADD COLUMN kubeconfig_received_at timestamptz;
`
