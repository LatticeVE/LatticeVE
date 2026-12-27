package database

const storageAutoscaleSchemaV34 = `
ALTER TABLE latticeve.virtual_machines
	ADD COLUMN IF NOT EXISTS preferred_storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT;

ALTER TABLE latticeve.k3s_clusters
	ADD COLUMN IF NOT EXISTS storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	ADD COLUMN IF NOT EXISTS autoscale_enabled boolean NOT NULL DEFAULT false,
	ADD COLUMN IF NOT EXISTS min_workers integer NOT NULL DEFAULT 0 CHECK (min_workers >= 0 AND min_workers <= 100),
	ADD COLUMN IF NOT EXISTS max_workers integer NOT NULL DEFAULT 5 CHECK (max_workers >= min_workers AND max_workers <= 100),
	ADD COLUMN IF NOT EXISTS scale_up_cpu_percent integer NOT NULL DEFAULT 80 CHECK (scale_up_cpu_percent BETWEEN 1 AND 100),
	ADD COLUMN IF NOT EXISTS scale_down_cpu_percent integer NOT NULL DEFAULT 25 CHECK (scale_down_cpu_percent BETWEEN 0 AND 99),
	ADD COLUMN IF NOT EXISTS cooldown_seconds integer NOT NULL DEFAULT 300 CHECK (cooldown_seconds >= 0),
	ADD COLUMN IF NOT EXISTS last_scaled_at timestamptz,
	ADD COLUMN IF NOT EXISTS last_scale_reason text NOT NULL DEFAULT '';

ALTER TABLE latticeve.autoscale_groups
	ADD COLUMN IF NOT EXISTS storage_pool_id uuid REFERENCES latticeve.storage_pools(id) ON DELETE RESTRICT,
	ADD COLUMN IF NOT EXISTS last_scaled_at timestamptz,
	ADD COLUMN IF NOT EXISTS last_scale_action text NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS last_avg_cpu_percent double precision;

CREATE TABLE IF NOT EXISTS latticeve.autoscale_group_members (
	autoscale_group_id uuid NOT NULL REFERENCES latticeve.autoscale_groups(id) ON DELETE CASCADE,
	vm_id uuid NOT NULL REFERENCES latticeve.virtual_machines(id) ON DELETE CASCADE,
	created_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (autoscale_group_id, vm_id)
);
CREATE INDEX IF NOT EXISTS autoscale_group_members_vm_idx ON latticeve.autoscale_group_members (vm_id);

CREATE TABLE IF NOT EXISTS latticeve.vm_metrics (
	vm_id uuid PRIMARY KEY REFERENCES latticeve.virtual_machines(id) ON DELETE CASCADE,
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE CASCADE,
	cpu_percent double precision NOT NULL DEFAULT 0 CHECK (cpu_percent >= 0 AND cpu_percent <= 100),
	memory_used_bytes bigint NOT NULL DEFAULT 0 CHECK (memory_used_bytes >= 0),
	memory_total_bytes bigint NOT NULL DEFAULT 0 CHECK (memory_total_bytes >= 0),
	observed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS vm_metrics_host_idx ON latticeve.vm_metrics (host_id, observed_at DESC);
`
