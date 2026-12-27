package database

const k3sCNISchemaV23 = `
ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN cni text NOT NULL DEFAULT 'flannel' CHECK (cni IN ('cilium', 'flannel'));

ALTER TABLE latticeve.k3s_clusters
	ALTER COLUMN cni SET DEFAULT 'cilium';
`
