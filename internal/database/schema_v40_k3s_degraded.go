package database

const k3sDegradedSchemaV40 = `
ALTER TABLE latticeve.k3s_clusters DROP CONSTRAINT IF EXISTS k3s_clusters_state_check;
ALTER TABLE latticeve.k3s_clusters ADD CONSTRAINT k3s_clusters_state_check
	CHECK (state IN ('creating', 'reconciling', 'ready', 'degraded', 'upgrading', 'deleting', 'deleted', 'error'));`
