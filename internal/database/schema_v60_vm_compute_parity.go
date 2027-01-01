package database

// vmComputeParitySchemaV60 adds UEFI / Secure Boot firmware mode and vTPM
// configuration to templates, ISOs, and virtual machines.
const vmComputeParitySchemaV60 = `
ALTER TABLE latticeve.templates
	ADD COLUMN IF NOT EXISTS firmware text NOT NULL DEFAULT 'bios'
		CHECK (firmware IN ('bios', 'uefi', 'uefi_secure')),
	ADD COLUMN IF NOT EXISTS tpm_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE latticeve.isos
	ADD COLUMN IF NOT EXISTS firmware text NOT NULL DEFAULT 'bios'
		CHECK (firmware IN ('bios', 'uefi', 'uefi_secure')),
	ADD COLUMN IF NOT EXISTS tpm_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE latticeve.virtual_machines
	ADD COLUMN IF NOT EXISTS firmware text NOT NULL DEFAULT 'bios'
		CHECK (firmware IN ('bios', 'uefi', 'uefi_secure')),
	ADD COLUMN IF NOT EXISTS tpm_enabled boolean NOT NULL DEFAULT false;
`
