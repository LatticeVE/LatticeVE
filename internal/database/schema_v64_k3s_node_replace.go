package database

// k3sNodeReplaceSchemaV64 adds one-click node replacement tracking and
// opt-in automatic unhealthy node healing for managed K3s clusters.
const k3sNodeReplaceSchemaV64 = `
ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN IF NOT EXISTS auto_heal_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS last_healed_at timestamptz;

ALTER TABLE latticeve.k3s_nodes
	ADD COLUMN IF NOT EXISTS replace_requested_at timestamptz,
	ADD COLUMN IF NOT EXISTS replace_reason text NOT NULL DEFAULT '';
`
