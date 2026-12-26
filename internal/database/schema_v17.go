package database

const ovnNetworkingSchemaV17 = `
ALTER TABLE latticeve.ip_allocations
	DROP CONSTRAINT IF EXISTS ip_allocations_allocation_type_check;

ALTER TABLE latticeve.ip_allocations
	ADD CONSTRAINT ip_allocations_allocation_type_check CHECK (allocation_type IN ('private', 'public'));

ALTER TABLE latticeve.security_groups
	ADD COLUMN desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	ADD COLUMN observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation);

ALTER TABLE latticeve.networks
	ADD COLUMN ovn_error text NOT NULL DEFAULT '';

ALTER TABLE latticeve.network_ports
	ADD COLUMN ovn_error text NOT NULL DEFAULT '';
`
