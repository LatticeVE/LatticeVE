package database

const jobsSchemaV3 = `
CREATE TABLE latticeve.jobs (
	id uuid PRIMARY KEY,
	project_id uuid NOT NULL REFERENCES latticeve.projects(id) ON DELETE RESTRICT,
	resource_type text NOT NULL CHECK (resource_type IN ('vm')),
	resource_id uuid NOT NULL,
	action text NOT NULL CHECK (action IN ('create', 'start', 'stop', 'delete')),
	idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
	request jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(request) = 'object'),
	status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
	attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
	fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
	lease_owner text,
	lease_until timestamptz,
	available_at timestamptz NOT NULL DEFAULT now(),
	last_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (project_id, idempotency_key),
	CHECK (attempts <= max_attempts),
	CHECK ((status = 'running') = (lease_owner IS NOT NULL AND lease_until IS NOT NULL))
);

CREATE INDEX jobs_queued_claim_idx ON latticeve.jobs (available_at, created_at) WHERE status = 'queued';
CREATE INDEX jobs_expired_claim_idx ON latticeve.jobs (lease_until, created_at) WHERE status = 'running';
CREATE INDEX jobs_project_created_idx ON latticeve.jobs (project_id, created_at DESC);
`
