package database

// defaultVMOfferingsSchemaV33 seeds a minimal global catalog. Existing
// installations keep any offering that already uses one of these names.
const defaultVMOfferingsSchemaV33 = `
INSERT INTO latticeve.vm_offerings (id, name, cpus, memory_bytes, root_disk_bytes, state)
VALUES
	('a1000000-0000-4000-8000-000000000001', 'small', 1, 2147483648, 21474836480, 'enabled'),
	('a1000000-0000-4000-8000-000000000002', 'medium', 2, 4294967296, 42949672960, 'enabled'),
	('a1000000-0000-4000-8000-000000000003', 'large', 4, 8589934592, 85899345920, 'enabled')
ON CONFLICT DO NOTHING;
`
