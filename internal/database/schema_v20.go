package database

const vmBootstrapSchemaV20 = `
ALTER TABLE latticeve.virtual_machines
	ADD COLUMN cloud_init_user_data text NOT NULL DEFAULT '',
	ADD COLUMN cloud_init_network_config text NOT NULL DEFAULT '';

ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN join_token text NOT NULL DEFAULT '',
	ADD COLUMN ssh_authorized_keys text[] NOT NULL DEFAULT '{}';
`
