package database

// k3sNodePoolsSchemaV65 adds multiple worker node pools per managed K3s
// cluster with independent instance type, architecture, template, autoscale
// bounds, labels, and taints.
const k3sNodePoolsSchemaV65 = `
CREATE TABLE IF NOT EXISTS latticeve.k3s_node_pools (
	id uuid PRIMARY KEY,
	cluster_id uuid NOT NULL,
	project_id uuid NOT NULL,
	name text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
	offering_id uuid NOT NULL REFERENCES latticeve.vm_offerings(id) ON DELETE RESTRICT,
	architecture text NOT NULL DEFAULT 'amd64' CHECK (architecture IN ('amd64', 'arm64')),
	template_id uuid REFERENCES latticeve.templates(id) ON DELETE RESTRICT,
	storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	desired_count integer NOT NULL DEFAULT 0 CHECK (desired_count >= 0 AND desired_count <= 100),
	autoscale_enabled boolean NOT NULL DEFAULT false,
	min_nodes integer NOT NULL DEFAULT 0 CHECK (min_nodes >= 0 AND min_nodes <= 100),
	max_nodes integer NOT NULL DEFAULT 5 CHECK (max_nodes >= 0 AND max_nodes <= 100 AND max_nodes >= min_nodes),
	last_scaled_at timestamptz,
	last_scale_reason text NOT NULL DEFAULT '',
	labels jsonb NOT NULL DEFAULT '{}'::jsonb,
	taints jsonb NOT NULL DEFAULT '[]'::jsonb,
	state text NOT NULL DEFAULT 'reconciling' CHECK (state IN ('reconciling', 'ready', 'deleting', 'deleted', 'error')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (id, cluster_id, project_id),
	FOREIGN KEY (cluster_id, project_id) REFERENCES latticeve.k3s_clusters(id, project_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS k3s_node_pools_cluster_name_idx ON latticeve.k3s_node_pools (cluster_id, name) WHERE state <> 'deleted';
CREATE INDEX IF NOT EXISTS k3s_node_pools_cluster_state_idx ON latticeve.k3s_node_pools (cluster_id, state);

ALTER TABLE latticeve.k3s_nodes
	ADD COLUMN IF NOT EXISTS node_pool_id uuid REFERENCES latticeve.k3s_node_pools(id) ON DELETE RESTRICT;

DROP INDEX IF EXISTS latticeve.k3s_nodes_cluster_role_ord_idx;
CREATE UNIQUE INDEX k3s_nodes_cluster_role_ord_idx ON latticeve.k3s_nodes (
	cluster_id,
	role,
	coalesce(node_pool_id, '00000000-0000-0000-0000-000000000000'::uuid),
	ordinal
) WHERE state <> 'deleted';

CREATE INDEX IF NOT EXISTS k3s_nodes_pool_state_idx ON latticeve.k3s_nodes (node_pool_id, state) WHERE node_pool_id IS NOT NULL;
`
