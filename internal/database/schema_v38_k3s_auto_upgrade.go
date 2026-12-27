package database

// k3sAutoUpgradeSchemaV38 adds GKE-style release-channel auto-upgrade settings
// to Kubernetes clusters.
const k3sAutoUpgradeSchemaV38 = `
ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN IF NOT EXISTS auto_upgrade_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS upgrade_channel text NOT NULL DEFAULT 'stable' CHECK (upgrade_channel IN ('stable', 'latest', 'patch')),
	ADD COLUMN IF NOT EXISTS last_upgraded_at timestamptz;
`
