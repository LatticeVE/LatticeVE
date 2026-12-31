package database

const defaultSGRulesSchemaV54 = `
-- Conflict-safe migration of old default SG egress allow-all rules (100/101 -> 2/3)
-- for databases already at schema 52/53 where a pre-existing user egress rule occupied
-- reserved priority 2 or 3: relocate that user rule to the lowest free priority >= 4
-- before moving 100/101 down to 2/3 (or remove redundant 100/101 rules).
DO $$
DECLARE
	sg_rec RECORD;
	slot int;
	target_cidr cidr;
	old_prio int;
	occupant_id uuid;
	occupant_is_default boolean;
	free_prio int;
	old_rule_id uuid;
BEGIN
	FOR sg_rec IN SELECT id FROM latticeve.security_groups WHERE name = 'default' LOOP
		FOR slot IN 2..3 LOOP
			target_cidr := CASE WHEN slot = 2 THEN '0.0.0.0/0'::cidr ELSE '::/0'::cidr END;
			old_prio := CASE WHEN slot = 2 THEN 100 ELSE 101 END;

			SELECT r.id,
				(r.action = 'allow' AND r.protocol = 'any' AND r.remote_cidr = target_cidr)
			INTO occupant_id, occupant_is_default
			FROM latticeve.security_group_rules r
			WHERE r.security_group_id = sg_rec.id AND r.direction = 'egress' AND r.priority = slot;

			IF occupant_id IS NOT NULL AND NOT occupant_is_default THEN
				SELECT s INTO free_prio
				FROM generate_series(4, 32767) AS s
				WHERE NOT EXISTS (
					SELECT 1 FROM latticeve.security_group_rules e
					WHERE e.security_group_id = sg_rec.id AND e.direction = 'egress' AND e.priority = s
				)
				LIMIT 1;
				IF free_prio IS NOT NULL THEN
					UPDATE latticeve.security_group_rules SET priority = free_prio WHERE id = occupant_id;
					occupant_id := NULL;
				END IF;
			END IF;

			SELECT r.id INTO old_rule_id
			FROM latticeve.security_group_rules r
			WHERE r.security_group_id = sg_rec.id
				AND r.direction = 'egress'
				AND r.priority = old_prio
				AND r.action = 'allow'
				AND r.protocol = 'any'
				AND r.remote_cidr = target_cidr;

			IF old_rule_id IS NOT NULL THEN
				IF occupant_id IS NULL THEN
					UPDATE latticeve.security_group_rules SET priority = slot WHERE id = old_rule_id;
				ELSE
					DELETE FROM latticeve.security_group_rules WHERE id = old_rule_id;
				END IF;
			END IF;
		END LOOP;
	END LOOP;
END $$;

UPDATE latticeve.security_groups
SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
WHERE name = 'default' AND state <> 'deleting';
`
