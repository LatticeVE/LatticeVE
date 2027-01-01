package database

// nicIndexSchemaV61 assigns each network port a stable owner-relative NIC
// index so cloud-init eth0..eth7 mapping and host interface order do not
// depend on random UUID tie-breakers when ports are created in one transaction.
const nicIndexSchemaV61 = `
ALTER TABLE latticeve.network_ports
	ADD COLUMN IF NOT EXISTS nic_index integer NOT NULL DEFAULT 0
		CHECK (nic_index >= 0);

WITH create_jobs AS (
	SELECT DISTINCT ON (j.project_id, j.resource_id)
		j.project_id,
		j.resource_id,
		j.request
	FROM latticeve.jobs j
	WHERE j.resource_type = 'vm' AND j.action = 'create'
	ORDER BY j.project_id, j.resource_id, j.created_at ASC
),
known AS (
	SELECT p.id,
		CASE
			WHEN lower(coalesce(cj.request->>'network_id', '')) = lower(p.network_id::text) THEN 0
			ELSE (
				SELECT ord.ordinality::integer
				FROM jsonb_array_elements_text(
					CASE
						WHEN jsonb_typeof(cj.request->'additional_network_ids') = 'array'
						THEN cj.request->'additional_network_ids'
						ELSE '[]'::jsonb
					END
				) WITH ORDINALITY AS ord(net_id, ordinality)
				WHERE lower(ord.net_id) = lower(p.network_id::text)
				LIMIT 1
			)
		END AS idx
	FROM latticeve.network_ports p
	JOIN create_jobs cj ON cj.project_id = p.project_id AND cj.resource_id = p.owner_id
	WHERE p.owner_type = 'vm'
		AND (
			lower(coalesce(cj.request->>'network_id', '')) = lower(p.network_id::text)
			OR EXISTS (
				SELECT 1
				FROM jsonb_array_elements_text(
					CASE
						WHEN jsonb_typeof(cj.request->'additional_network_ids') = 'array'
						THEN cj.request->'additional_network_ids'
						ELSE '[]'::jsonb
					END
				) AS extra(net_id)
				WHERE lower(extra.net_id) = lower(p.network_id::text)
			)
		)
),
maxima AS (
	SELECT p.project_id,
		p.owner_type,
		p.owner_id,
		coalesce(MAX(k.idx), -1) AS max_idx
	FROM latticeve.network_ports p
	LEFT JOIN known k ON k.id = p.id
	WHERE p.owner_type = 'vm'
	GROUP BY p.project_id, p.owner_type, p.owner_id
),
unassigned AS (
	SELECT p.id,
		m.max_idx + row_number() OVER (
			PARTITION BY p.project_id, p.owner_type, p.owner_id
			ORDER BY p.created_at ASC, p.id ASC
		) AS idx
	FROM latticeve.network_ports p
	JOIN maxima m
		ON m.project_id = p.project_id
		AND m.owner_type = p.owner_type
		AND m.owner_id = p.owner_id
	WHERE p.owner_type = 'vm'
		AND NOT EXISTS (SELECT 1 FROM known k WHERE k.id = p.id)
)
UPDATE latticeve.network_ports p
SET nic_index = coalesce(
	(SELECT k.idx FROM known k WHERE k.id = p.id),
	(SELECT u.idx FROM unassigned u WHERE u.id = p.id),
	0
)
WHERE p.owner_type = 'vm';

CREATE INDEX IF NOT EXISTS network_ports_owner_nic_idx
	ON latticeve.network_ports (owner_type, owner_id, nic_index);
`
