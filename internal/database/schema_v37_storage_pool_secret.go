package database

// storagePoolSecretSchemaV37 stores optional encrypted backend credentials
// (such as CephX keys) separately from plain backend_config metadata.
const storagePoolSecretSchemaV37 = `
ALTER TABLE latticeve.storage_pools
	ADD COLUMN IF NOT EXISTS backend_secret_enc bytea;
`
