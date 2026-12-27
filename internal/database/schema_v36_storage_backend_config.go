package database

// storageBackendConfigSchemaV36 persists backend-specific storage pool
// configuration (directory, NFS, LVM, Ceph RBD) alongside each pool record.
const storageBackendConfigSchemaV36 = `
ALTER TABLE latticeve.storage_pools
	ADD COLUMN IF NOT EXISTS backend_config jsonb NOT NULL DEFAULT '{}'::jsonb;
`
