package database

// vmCloneSchemaV68 adds the 'vm_clone' job action for direct VM cloning
// (stopped VMs and running KVM VMs with optional quiesce/pause and data volumes).
const vmCloneSchemaV68 = `
ALTER TABLE latticeve.jobs
	DROP CONSTRAINT IF EXISTS jobs_action_check;
ALTER TABLE latticeve.jobs
	ADD CONSTRAINT jobs_action_check CHECK (action IN (
		'create', 'start', 'stop', 'delete', 'migrate',
		'volume_attach', 'volume_detach', 'volume_resize', 'volume_delete',
		'volume_snapshot_create', 'volume_snapshot_delete', 'volume_clone',
		'vm_snapshot_create', 'vm_snapshot_revert', 'vm_snapshot_delete', 'vm_snapshot_clone',
		'vm_export_template', 'vm_clone',
		'backup_create', 'backup_restore', 'backup_delete'
	));
`
