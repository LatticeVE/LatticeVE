package database

const hostCapabilitiesSchemaV9 = `
ALTER TABLE latticeve.hosts
	ADD COLUMN architecture text NOT NULL DEFAULT '',
	ADD COLUMN kvm_available boolean NOT NULL DEFAULT false,
	ADD COLUMN libvirt_version text NOT NULL DEFAULT '';
`
