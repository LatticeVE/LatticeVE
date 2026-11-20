package database

const rawTemplateSchemaV14 = `
ALTER TABLE latticeve.templates
	ADD COLUMN raw_size_bytes bigint,
	ADD COLUMN raw_sha256 bytea,
	ADD CHECK (num_nonnulls(raw_size_bytes, raw_sha256) = 0 OR
		(num_nonnulls(raw_size_bytes, raw_sha256) = 2 AND raw_size_bytes > 0
		 AND raw_size_bytes % 512 = 0 AND octet_length(raw_sha256) = 32));

ALTER TABLE latticeve.vm_root_disk_intents
	ADD COLUMN template_id uuid REFERENCES latticeve.templates(id) ON DELETE RESTRICT,
	ADD COLUMN raw_size_bytes bigint,
	ADD COLUMN raw_sha256 bytea,
	ADD CHECK (num_nonnulls(template_id, raw_size_bytes, raw_sha256) = 0 OR
		(num_nonnulls(template_id, raw_size_bytes, raw_sha256) = 3 AND raw_size_bytes > 0
		 AND raw_size_bytes % 512 = 0 AND raw_size_bytes <= size_bytes
		 AND size_bytes % 512 = 0 AND octet_length(raw_sha256) = 32));
`
