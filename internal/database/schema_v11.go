package database

const hostCapacitySchemaV11 = `
ALTER TABLE latticeve.hosts
	DROP CONSTRAINT hosts_cpus_check,
	DROP CONSTRAINT hosts_memory_bytes_check,
	ADD CONSTRAINT hosts_cpus_nonnegative CHECK (cpus >= 0),
	ADD CONSTRAINT hosts_memory_nonnegative CHECK (memory_bytes >= 0);

UPDATE latticeve.hosts
	SET cpus=0,memory_bytes=0
	WHERE last_heartbeat_at IS NULL;
`
