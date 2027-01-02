package database

// k3sNodeHealthSchemaV70 persists per-node Kubernetes health state and
// diagnostic reason on managed K3s nodes so operators can immediately see
// which node caused a degraded cluster even when the control plane API is
// unreachable or a VM appears running.
const k3sNodeHealthSchemaV70 = `
ALTER TABLE latticeve.k3s_nodes
	ADD COLUMN IF NOT EXISTS health_state text NOT NULL DEFAULT 'unknown'
		CHECK (health_state IN ('unknown', 'ready', 'not_ready', 'not_joined', 'unreachable', 'unhealthy')),
	ADD COLUMN IF NOT EXISTS health_reason text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS health_checked_at timestamptz;
`
