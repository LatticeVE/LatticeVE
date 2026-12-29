package database

const hardeningSchemaV48 = `
ALTER TABLE latticeve.virtual_machines
	ADD COLUMN IF NOT EXISTS cloud_init_encrypted boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS jobs_project_resource_active_idx
	ON latticeve.jobs (project_id, resource_id)
	WHERE status IN ('queued', 'running');

CREATE INDEX IF NOT EXISTS jobs_project_updated_idx
	ON latticeve.jobs (project_id, updated_at DESC, id);

CREATE UNIQUE INDEX IF NOT EXISTS volumes_attached_vm_device_uidx
	ON latticeve.volumes (attached_vm_id, device_name)
	WHERE attached_vm_id IS NOT NULL AND device_name <> '' AND state <> 'deleted';

CREATE INDEX IF NOT EXISTS volumes_project_state_idx
	ON latticeve.volumes (project_id, state);

CREATE INDEX IF NOT EXISTS vm_snapshots_policy_created_idx
	ON latticeve.vm_snapshots (project_id, policy_id, created_at DESC)
	WHERE policy_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS volume_snapshots_policy_created_idx
	ON latticeve.volume_snapshots (project_id, policy_id, created_at DESC)
	WHERE policy_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS load_balancers_vpc_vip_uidx
	ON latticeve.load_balancers (vpc_id, vip, protocol, vip_port)
	WHERE vpc_id IS NOT NULL AND state <> 'deleting';

CREATE INDEX IF NOT EXISTS browser_sessions_expires_idx
	ON latticeve.browser_sessions (expires_at);

CREATE INDEX IF NOT EXISTS oidc_auth_states_expires_idx
	ON latticeve.oidc_auth_states (expires_at);
`
