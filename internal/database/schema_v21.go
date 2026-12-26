package database

const sharedStorageSchemaV21 = `
ALTER TABLE latticeve.storage_pools
	DROP CONSTRAINT IF EXISTS storage_pools_backend_check,
	ADD CONSTRAINT storage_pools_backend_check CHECK (backend IN ('directory', 'nfs', 'lvm', 'ceph')),
	ADD COLUMN shared boolean NOT NULL DEFAULT false;
`
