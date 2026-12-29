package database

const k3sDay2SchemaV44 = `
CREATE TABLE IF NOT EXISTS latticeve.k3s_etcd_snapshots (
	id uuid PRIMARY KEY,
	cluster_id uuid NOT NULL REFERENCES latticeve.k3s_clusters(id) ON DELETE CASCADE,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE CASCADE,
	name text NOT NULL,
	description text NOT NULL DEFAULT '',
	k3s_version text NOT NULL,
	control_plane_count integer NOT NULL CHECK (control_plane_count >= 1),
	vm_snapshots jsonb NOT NULL DEFAULT '[]'::jsonb,
	size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	state text NOT NULL DEFAULT 'creating' CHECK (state IN ('creating','ready','restoring','deleting','deleted','error')),
	last_error text NOT NULL DEFAULT '',
	created_by_subject text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX IF NOT EXISTS k3s_etcd_snapshots_cluster_name_idx
	ON latticeve.k3s_etcd_snapshots (cluster_id, name)
	WHERE state <> 'deleted';

CREATE INDEX IF NOT EXISTS k3s_etcd_snapshots_cluster_created_idx
	ON latticeve.k3s_etcd_snapshots (cluster_id, created_at DESC);

ALTER TABLE latticeve.load_balancers ALTER COLUMN vpc_id DROP NOT NULL;
ALTER TABLE latticeve.load_balancers ADD COLUMN IF NOT EXISTS network_id uuid REFERENCES latticeve.networks(id) ON DELETE RESTRICT;
ALTER TABLE latticeve.load_balancers ADD COLUMN IF NOT EXISTS k3s_cluster_id uuid REFERENCES latticeve.k3s_clusters(id) ON DELETE CASCADE;
ALTER TABLE latticeve.load_balancers ADD COLUMN IF NOT EXISTS k3s_service_namespace text NOT NULL DEFAULT '';
ALTER TABLE latticeve.load_balancers ADD COLUMN IF NOT EXISTS k3s_service_name text NOT NULL DEFAULT '';
ALTER TABLE latticeve.load_balancers ADD COLUMN IF NOT EXISTS k3s_port_name text NOT NULL DEFAULT '';

DO $$
BEGIN
	ALTER TABLE latticeve.load_balancers
		ADD CONSTRAINT load_balancers_scope_check CHECK (vpc_id IS NOT NULL OR network_id IS NOT NULL);
EXCEPTION WHEN duplicate_object THEN
	NULL;
END $$;

CREATE INDEX IF NOT EXISTS load_balancers_k3s_cluster_idx
	ON latticeve.load_balancers (k3s_cluster_id)
	WHERE k3s_cluster_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS load_balancers_network_vip_port_idx
	ON latticeve.load_balancers (network_id, vip, protocol, vip_port)
	WHERE network_id IS NOT NULL AND state <> 'deleting';
`
