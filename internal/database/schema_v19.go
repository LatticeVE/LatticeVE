package database

const k3sLifecycleSchemaV19 = `
CREATE TABLE latticeve.k3s_clusters (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	network_id uuid NOT NULL,
	name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	k3s_version text NOT NULL CHECK (length(k3s_version) BETWEEN 1 AND 64),
	template_id uuid NOT NULL REFERENCES latticeve.templates(id) ON DELETE RESTRICT,
	control_plane_offering_id uuid NOT NULL REFERENCES latticeve.vm_offerings(id) ON DELETE RESTRICT,
	worker_offering_id uuid NOT NULL REFERENCES latticeve.vm_offerings(id) ON DELETE RESTRICT,
	control_plane_count integer NOT NULL DEFAULT 1 CHECK (control_plane_count IN (1, 3, 5)),
	worker_count integer NOT NULL DEFAULT 0 CHECK (worker_count >= 0 AND worker_count <= 100),
	api_endpoint text NOT NULL DEFAULT '',
	join_token_hash bytea NOT NULL CHECK (octet_length(join_token_hash) = 32),
	state text NOT NULL DEFAULT 'creating' CHECK (state IN ('creating', 'reconciling', 'ready', 'upgrading', 'deleting', 'deleted', 'error')),
	desired_generation bigint NOT NULL DEFAULT 1 CHECK (desired_generation > 0),
	observed_generation bigint NOT NULL DEFAULT 0 CHECK (observed_generation >= 0 AND observed_generation <= desired_generation),
	last_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (id, project_id),
	FOREIGN KEY (network_id, project_id) REFERENCES latticeve.networks(id, project_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX k3s_clusters_project_name_idx ON latticeve.k3s_clusters (project_id, name) WHERE state <> 'deleted';
CREATE INDEX k3s_clusters_project_state_idx ON latticeve.k3s_clusters (project_id, state);

CREATE TABLE latticeve.k3s_nodes (
	id uuid PRIMARY KEY,
	cluster_id uuid NOT NULL,
	project_id uuid NOT NULL,
	role text NOT NULL CHECK (role IN ('server', 'agent')),
	ordinal integer NOT NULL CHECK (ordinal >= 0),
	vm_id uuid UNIQUE REFERENCES latticeve.virtual_machines(id) ON DELETE RESTRICT,
	port_id uuid UNIQUE REFERENCES latticeve.network_ports(id) ON DELETE RESTRICT,
	node_ip inet,
	k3s_version text NOT NULL CHECK (length(k3s_version) BETWEEN 1 AND 64),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'provisioning', 'joining', 'ready', 'deleting', 'deleted', 'error')),
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	FOREIGN KEY (cluster_id, project_id) REFERENCES latticeve.k3s_clusters(id, project_id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX k3s_nodes_cluster_role_ord_idx ON latticeve.k3s_nodes (cluster_id, role, ordinal) WHERE state <> 'deleted';
CREATE INDEX k3s_nodes_cluster_state_idx ON latticeve.k3s_nodes (cluster_id, state);
`
