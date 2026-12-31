package database

const securityGroupBackfillSchemaV55 = `
-- Backfill project 'default' security groups onto pre-existing ungrouped active ports
-- and managed 'k3s-<id8>' security groups onto pre-existing active K3s clusters so
-- upgrading to default-deny ACLs does not break existing VM egress or K3s API/inter-node traffic.
DO $$
DECLARE
	proj_rec RECORD;
	sg_id uuid;
	cl_rec RECORD;
	k3s_sg_name text;
	k3s_sg_id uuid;
BEGIN
	-- 1. Ensure every project with ungrouped active ports has a 'default' SG (egress allow)
	--    and attach those ports to it.
	FOR proj_rec IN
		SELECT DISTINCT p.project_id
		FROM latticeve.network_ports p
		WHERE p.state <> 'deleting'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.port_security_groups psg WHERE psg.port_id = p.id
			)
	LOOP
		INSERT INTO latticeve.security_groups (id, project_id, name, description)
		VALUES (gen_random_uuid(), proj_rec.project_id, 'default', 'Default project security group (allow egress, deny ingress)')
		ON CONFLICT (project_id, name) DO NOTHING;

		SELECT id INTO sg_id
		FROM latticeve.security_groups
		WHERE project_id = proj_rec.project_id AND name = 'default' AND state <> 'deleting';

		IF sg_id IS NOT NULL THEN
			INSERT INTO latticeve.security_group_rules
				(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr)
			VALUES
				(gen_random_uuid(), proj_rec.project_id, sg_id, 'egress', 2, 'allow', 'any', '0.0.0.0/0'::cidr),
				(gen_random_uuid(), proj_rec.project_id, sg_id, 'egress', 3, 'allow', 'any', '::/0'::cidr)
			ON CONFLICT (security_group_id, direction, priority) DO NOTHING;

			INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
			SELECT p.id, sg_id, p.project_id
			FROM latticeve.network_ports p
			WHERE p.project_id = proj_rec.project_id
				AND p.state <> 'deleting'
				AND NOT EXISTS (
					SELECT 1 FROM latticeve.port_security_groups psg WHERE psg.port_id = p.id
				)
			ON CONFLICT DO NOTHING;

			UPDATE latticeve.security_groups
			SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE id = sg_id;
		END IF;
	END LOOP;

	-- 2. Ensure every active K3s cluster has its managed 'k3s-<id8>' SG allowing
	--    TCP 6443 (API server) + intra-network/VPC inter-node traffic, attached to all active node ports.
	FOR cl_rec IN
		SELECT c.id, c.project_id, c.name,
			coalesce(v.cidr::cidr, n.ipv4_cidr) AS v4_cidr,
			n.ipv6_prefix AS v6_cidr
		FROM latticeve.k3s_clusters c
		JOIN latticeve.networks n ON n.id = c.network_id
		LEFT JOIN latticeve.vpcs v ON v.id = n.vpc_id
		WHERE c.state NOT IN ('deleted', 'deleting')
	LOOP
		k3s_sg_name := 'k3s-' || lower(left(cl_rec.id::text, 8));

		INSERT INTO latticeve.security_groups (id, project_id, name, description)
		VALUES (gen_random_uuid(), cl_rec.project_id, k3s_sg_name, left('Managed security group for K3s cluster ' || cl_rec.name, 256))
		ON CONFLICT (project_id, name) DO NOTHING;

		SELECT id INTO k3s_sg_id
		FROM latticeve.security_groups
		WHERE project_id = cl_rec.project_id AND name = k3s_sg_name AND state <> 'deleting';

		IF k3s_sg_id IS NOT NULL THEN
			INSERT INTO latticeve.security_group_rules
				(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, port_start, port_end)
			VALUES
				(gen_random_uuid(), cl_rec.project_id, k3s_sg_id, 'ingress', 10, 'allow', 'tcp', '0.0.0.0/0'::cidr, 6443, 6443),
				(gen_random_uuid(), cl_rec.project_id, k3s_sg_id, 'ingress', 11, 'allow', 'tcp', '::/0'::cidr, 6443, 6443)
			ON CONFLICT (security_group_id, direction, priority) DO NOTHING;

			IF cl_rec.v4_cidr IS NOT NULL THEN
				INSERT INTO latticeve.security_group_rules
					(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr)
				VALUES
					(gen_random_uuid(), cl_rec.project_id, k3s_sg_id, 'ingress', 12, 'allow', 'any', cl_rec.v4_cidr)
				ON CONFLICT (security_group_id, direction, priority) DO NOTHING;
			END IF;

			IF cl_rec.v6_cidr IS NOT NULL THEN
				INSERT INTO latticeve.security_group_rules
					(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr)
				VALUES
					(gen_random_uuid(), cl_rec.project_id, k3s_sg_id, 'ingress', 13, 'allow', 'any', cl_rec.v6_cidr)
				ON CONFLICT (security_group_id, direction, priority) DO NOTHING;
			END IF;

			INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
			SELECT kn.port_id, k3s_sg_id, cl_rec.project_id
			FROM latticeve.k3s_nodes kn
			JOIN latticeve.network_ports p ON p.id = kn.port_id AND p.state <> 'deleting'
			WHERE kn.cluster_id = cl_rec.id AND kn.state NOT IN ('deleted', 'deleting') AND kn.port_id IS NOT NULL
			ON CONFLICT DO NOTHING;

			UPDATE latticeve.security_groups
			SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE id = k3s_sg_id;
		END IF;
	END LOOP;
END $$;
`
