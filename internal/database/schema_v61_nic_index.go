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
requested_slots AS (
	SELECT cj.project_id,
		cj.resource_id AS owner_id,
		lower(slot.net_id) AS network_id,
		slot.idx,
		row_number() OVER (
			PARTITION BY cj.project_id, cj.resource_id, lower(slot.net_id)
			ORDER BY slot.idx ASC
		) AS occ
	FROM create_jobs cj
	CROSS JOIN LATERAL (
		SELECT cj.request->>'network_id' AS net_id, 0 AS idx
		WHERE coalesce(cj.request->>'network_id', '') <> ''
		UNION ALL
		SELECT ord.net_id, ord.ordinality::integer AS idx
		FROM jsonb_array_elements_text(
			CASE
				WHEN jsonb_typeof(cj.request->'additional_network_ids') = 'array'
				THEN cj.request->'additional_network_ids'
				ELSE '[]'::jsonb
			END
		) WITH ORDINALITY AS ord(net_id, ordinality)
		WHERE coalesce(ord.net_id, '') <> ''
	) AS slot
),
vm_ports_ranked AS (
	SELECT p.id,
		p.project_id,
		p.owner_type,
		p.owner_id,
		lower(p.network_id::text) AS network_id,
		p.created_at,
		row_number() OVER (
			PARTITION BY p.project_id, p.owner_id, p.network_id
			ORDER BY p.created_at ASC, p.id ASC
		) AS occ
	FROM latticeve.network_ports p
	WHERE p.owner_type = 'vm'
),
known AS (
	SELECT vp.id, rs.idx
	FROM vm_ports_ranked vp
	JOIN requested_slots rs
		ON rs.project_id = vp.project_id
		AND rs.owner_id = vp.owner_id
		AND rs.network_id = vp.network_id
		AND rs.occ = vp.occ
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
