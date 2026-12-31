package database

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) ListSecurityGroups(ctx context.Context, projectID string) ([]catalog.SecurityGroup, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, name, description, state, desired_generation, observed_generation, created_at, updated_at
		FROM latticeve.security_groups WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY name, id`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.SecurityGroup, 0)
	for rows.Next() {
		var item catalog.SecurityGroup
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) GetSecurityGroup(ctx context.Context, projectID, sgID string) (catalog.SecurityGroup, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(sgID) {
		return catalog.SecurityGroup{}, catalog.ErrInvalidSpecification
	}
	var item catalog.SecurityGroup
	err := c.pool.QueryRow(ctx, `SELECT id::text, project_id::text, name, description, state, desired_generation, observed_generation, created_at, updated_at
		FROM latticeve.security_groups WHERE project_id = $1 AND id = $2 AND ($3::bool OR state <> 'deleting')`, projectID, sgID, catalog.IncludeDeleting(ctx)).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	rRows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, security_group_id::text, direction, priority, action, protocol, remote_cidr::text, port_start, port_end, created_at
		FROM latticeve.security_group_rules WHERE project_id = $1 AND security_group_id = $2 ORDER BY direction, priority, id`, projectID, sgID)
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	for rRows.Next() {
		var r catalog.SecurityGroupRule
		var ps, pe pgtype.Int4
		if err := rRows.Scan(&r.ID, &r.ProjectID, &r.SecurityGroupID, &r.Direction, &r.Priority, &r.Action, &r.Protocol, &r.RemoteCIDR, &ps, &pe, &r.CreatedAt); err != nil {
			rRows.Close()
			return catalog.SecurityGroup{}, err
		}
		if ps.Valid {
			v := int(ps.Int32)
			r.PortStart = &v
		}
		if pe.Valid {
			v := int(pe.Int32)
			r.PortEnd = &v
		}
		item.Rules = append(item.Rules, r)
	}
	if err := rRows.Err(); err != nil {
		rRows.Close()
		return catalog.SecurityGroup{}, err
	}
	rRows.Close()

	pRows, err := c.pool.Query(ctx, `SELECT port_id::text FROM latticeve.port_security_groups WHERE project_id = $1 AND security_group_id = $2 ORDER BY port_id`, projectID, sgID)
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	for pRows.Next() {
		var pid string
		if err := pRows.Scan(&pid); err != nil {
			pRows.Close()
			return catalog.SecurityGroup{}, err
		}
		item.PortIDs = append(item.PortIDs, pid)
	}
	pRows.Close()
	return item, pRows.Err()
}

func (c *Catalog) CreateSecurityGroup(ctx context.Context, spec catalog.SecurityGroupSpec) (catalog.SecurityGroup, error) {
	name := strings.TrimSpace(spec.Name)
	desc := strings.TrimSpace(spec.Description)
	if !catalog.ValidUUID(spec.ProjectID) || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') || len([]rune(name)) < 1 || len([]rune(name)) > 128 ||
		!utf8.ValidString(desc) || strings.ContainsRune(desc, '\x00') || len([]rune(desc)) > 512 {
		return catalog.SecurityGroup{}, catalog.ErrInvalidSpecification
	}
	id, err := newUUID()
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	var item catalog.SecurityGroup
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name, description)
		SELECT $1, p.id, $3, $4 FROM latticeve.projects p JOIN latticeve.accounts a ON a.id = p.account_id
		WHERE p.id = $2 AND p.state = 'enabled' AND a.state = 'enabled'
		RETURNING id::text, project_id::text, name, description, state, desired_generation, observed_generation, created_at, updated_at`,
		id, spec.ProjectID, name, desc).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.SecurityGroup{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) DeleteSecurityGroup(ctx context.Context, projectID, sgID string) (catalog.SecurityGroup, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(sgID) {
		return catalog.SecurityGroup{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	defer tx.Rollback(context.Background())

	var name, state string
	err = tx.QueryRow(ctx, `SELECT name, state FROM latticeve.security_groups
		WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, sgID).Scan(&name, &state)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state == "deleting") {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	if name == "default" {
		return catalog.SecurityGroup{}, fmt.Errorf("%w: project default security group cannot be deleted", catalog.ErrConflict)
	}
	if managedK3s, err := isActiveK3sManagedSecurityGroupTx(ctx, tx, projectID, name); err != nil {
		return catalog.SecurityGroup{}, err
	} else if managedK3s {
		return catalog.SecurityGroup{}, fmt.Errorf("%w: controller-managed K3s security group cannot be deleted while cluster is active", catalog.ErrConflict)
	}
	var item catalog.SecurityGroup
	err = tx.QueryRow(ctx, `UPDATE latticeve.security_groups
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE project_id = $1 AND id = $2 AND state <> 'deleting'
		RETURNING id::text, project_id::text, name, description, state, desired_generation, observed_generation, created_at, updated_at`,
		projectID, sgID).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.SecurityGroup{}, err
	}
	if _, err := tx.Exec(ctx, `WITH locked AS (
		SELECT id FROM latticeve.network_ports
		WHERE id IN (SELECT port_id FROM latticeve.port_security_groups WHERE security_group_id = $1)
		ORDER BY id
		FOR UPDATE
	)
	UPDATE latticeve.network_ports p
	SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
	FROM locked WHERE p.id = locked.id`, sgID); err != nil {
		return catalog.SecurityGroup{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.SecurityGroup{}, err
	}
	return item, nil
}

func (c *Catalog) AddSecurityGroupRule(ctx context.Context, spec catalog.SecurityGroupRuleSpec) (catalog.SecurityGroupRule, error) {
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SecurityGroupID) {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: project_id and security_group_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	if spec.Direction != "ingress" && spec.Direction != "egress" {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: direction must be ingress or egress", catalog.ErrInvalidSpecification)
	}
	if spec.Priority < 4 || spec.Priority > 32767 {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: priority must be between 4 and 32767", catalog.ErrInvalidSpecification)
	}
	if spec.Action != "allow" && spec.Action != "deny" {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: action must be allow or deny", catalog.ErrInvalidSpecification)
	}
	if spec.Protocol != "any" && spec.Protocol != "tcp" && spec.Protocol != "udp" && spec.Protocol != "icmp" && spec.Protocol != "icmpv6" {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: protocol must be any, tcp, udp, icmp, or icmpv6", catalog.ErrInvalidSpecification)
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(spec.RemoteCIDR))
	if err != nil {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: remote_cidr %q must be a valid IPv4 or IPv6 CIDR", catalog.ErrInvalidSpecification, spec.RemoteCIDR)
	}
	if spec.Protocol == "icmp" && !prefix.Addr().Is4() {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: icmp protocol requires an IPv4 remote_cidr", catalog.ErrInvalidSpecification)
	}
	if spec.Protocol == "icmpv6" && !prefix.Addr().Is6() {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: icmpv6 protocol requires an IPv6 remote_cidr", catalog.ErrInvalidSpecification)
	}
	if spec.Protocol == "tcp" || spec.Protocol == "udp" {
		if spec.PortStart == nil || spec.PortEnd == nil {
			return catalog.SecurityGroupRule{}, fmt.Errorf("%w: port_start and port_end are required for %s rules", catalog.ErrInvalidSpecification, spec.Protocol)
		}
		if *spec.PortStart < 1 || *spec.PortStart > 65535 || *spec.PortEnd < *spec.PortStart || *spec.PortEnd > 65535 {
			return catalog.SecurityGroupRule{}, fmt.Errorf("%w: port_start (%d) and port_end (%d) must be within 1-65535 with port_start <= port_end", catalog.ErrInvalidSpecification, *spec.PortStart, *spec.PortEnd)
		}
	} else if spec.PortStart != nil || spec.PortEnd != nil {
		return catalog.SecurityGroupRule{}, fmt.Errorf("%w: port_start and port_end are only valid for tcp or udp rules", catalog.ErrInvalidSpecification)
	}

	id, err := newUUID()
	if err != nil {
		return catalog.SecurityGroupRule{}, err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.SecurityGroupRule{}, err
	}
	defer tx.Rollback(context.Background())

	var sgName, state string
	if err := tx.QueryRow(ctx, `SELECT name, state FROM latticeve.security_groups WHERE project_id = $1 AND id = $2 FOR UPDATE`,
		spec.ProjectID, spec.SecurityGroupID).Scan(&sgName, &state); errors.Is(err, pgx.ErrNoRows) {
		return catalog.SecurityGroupRule{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.SecurityGroupRule{}, err
	}
	if state == "deleting" {
		return catalog.SecurityGroupRule{}, catalog.ErrConflict
	}
	if spec.Direction == "ingress" && spec.Priority >= 10 && spec.Priority <= 13 {
		if managedK3s, err := isActiveK3sManagedSecurityGroupTx(ctx, tx, spec.ProjectID, sgName); err != nil {
			return catalog.SecurityGroupRule{}, err
		} else if managedK3s {
			return catalog.SecurityGroupRule{}, fmt.Errorf("%w: ingress priorities 10-13 are reserved for controller-managed K3s rules", catalog.ErrInvalidSpecification)
		}
	}

	var psArg, peArg any
	if spec.PortStart != nil {
		psArg = *spec.PortStart
		peArg = *spec.PortEnd
	}
	var item catalog.SecurityGroupRule
	var ps, pe pgtype.Int4
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.security_group_rules
		(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, port_start, port_end)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::cidr, $9, $10)
		RETURNING id::text, project_id::text, security_group_id::text, direction, priority, action, protocol, remote_cidr::text, port_start, port_end, created_at`,
		id, spec.ProjectID, spec.SecurityGroupID, spec.Direction, spec.Priority, spec.Action, spec.Protocol, prefix.Masked().String(), psArg, peArg).
		Scan(&item.ID, &item.ProjectID, &item.SecurityGroupID, &item.Direction, &item.Priority, &item.Action, &item.Protocol, &item.RemoteCIDR, &ps, &pe, &item.CreatedAt)
	if err != nil {
		return catalog.SecurityGroupRule{}, mapConflict(err)
	}
	if ps.Valid {
		v := int(ps.Int32)
		item.PortStart = &v
	}
	if pe.Valid {
		v := int(pe.Int32)
		item.PortEnd = &v
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, spec.SecurityGroupID); err != nil {
		return catalog.SecurityGroupRule{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.SecurityGroupRule{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteSecurityGroupRule(ctx context.Context, projectID, sgID, ruleID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(sgID) || !catalog.ValidUUID(ruleID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var sgName, sgState string
	if err := tx.QueryRow(ctx, `SELECT name, state FROM latticeve.security_groups
		WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, sgID).Scan(&sgName, &sgState); errors.Is(err, pgx.ErrNoRows) || (err == nil && sgState == "deleting") {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	var managed bool
	if err := tx.QueryRow(ctx, `SELECT managed FROM latticeve.security_group_rules
		WHERE project_id = $1 AND security_group_id = $2 AND id = $3`, projectID, sgID, ruleID).Scan(&managed); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	if managed {
		if sgName == "default" {
			return fmt.Errorf("%w: default security group egress rules cannot be deleted", catalog.ErrConflict)
		}
		if managedK3s, err := isActiveK3sManagedSecurityGroupTx(ctx, tx, projectID, sgName); err != nil {
			return err
		} else if managedK3s {
			return fmt.Errorf("%w: controller-managed K3s security group rules cannot be deleted while cluster is active", catalog.ErrConflict)
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM latticeve.security_group_rules WHERE project_id = $1 AND security_group_id = $2 AND id = $3`, projectID, sgID, ruleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) AttachPortSecurityGroup(ctx context.Context, projectID, portID, sgID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(portID) || !catalog.ValidUUID(sgID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	// Canonical lock order across SG/port mutations: security_groups -> network_ports.
	var sgState, portState string
	if err := tx.QueryRow(ctx, `SELECT state FROM latticeve.security_groups WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, sgID).Scan(&sgState); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT state FROM latticeve.network_ports WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, portID).Scan(&portState); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	if portState == "deleting" || sgState == "deleting" {
		return catalog.ErrConflict
	}
	tag, err := tx.Exec(ctx, `INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, portID, sgID, projectID)
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, portID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (c *Catalog) DetachPortSecurityGroup(ctx context.Context, projectID, portID, sgID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(portID) || !catalog.ValidUUID(sgID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	// Canonical lock order: security_groups -> network_ports.
	var sgName, sgState string
	if err := tx.QueryRow(ctx, `SELECT name, state FROM latticeve.security_groups WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, sgID).Scan(&sgName, &sgState); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	var portState string
	if err := tx.QueryRow(ctx, `SELECT state FROM latticeve.network_ports WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, portID).Scan(&portState); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	if strings.HasPrefix(sgName, "k3s-") {
		var protectedK3sPort bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.k3s_nodes kn
			JOIN latticeve.k3s_clusters c ON c.id = kn.cluster_id
			WHERE kn.port_id = $1 AND c.project_id = $2
				AND kn.state NOT IN ('deleted', 'deleting')
				AND c.state NOT IN ('deleted', 'deleting')
				AND 'k3s-' || lower(left(c.id::text, 8)) = $3
		)`, portID, projectID, sgName).Scan(&protectedK3sPort); err != nil {
			return err
		}
		if protectedK3sPort {
			return fmt.Errorf("%w: controller-managed K3s security group cannot be detached from an active K3s node port", catalog.ErrConflict)
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM latticeve.port_security_groups WHERE project_id = $1 AND port_id = $2 AND security_group_id = $3`, projectID, portID, sgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, portID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func ensureProjectDefaultSecurityGroupForPortTx(ctx context.Context, tx pgx.Tx, projectID, portID string) error {
	newSGID, err := newUUID()
	if err != nil {
		return err
	}
	insTag, err := tx.Exec(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name, description)
		VALUES ($1, $2, 'default', 'Default project security group (allow egress, deny ingress)')
		ON CONFLICT (project_id, name) DO NOTHING`, newSGID, projectID)
	if err != nil {
		return err
	}
	var sgID, sgState string
	if err := tx.QueryRow(ctx, `SELECT id::text, state FROM latticeve.security_groups
		WHERE project_id = $1 AND name = 'default' FOR UPDATE`, projectID).Scan(&sgID, &sgState); err != nil {
		return err
	}
	if sgState == "deleting" {
		return nil
	}
	if insTag.RowsAffected() > 0 {
		for _, rule := range []struct {
			prio int
			cidr string
		}{
			{2, "0.0.0.0/0"},
			{3, "::/0"},
		} {
			rID, err := newUUID()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.security_group_rules
				(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, managed)
				VALUES ($1, $2, $3, 'egress', $4, 'allow', 'any', $5::cidr, true)
				ON CONFLICT (security_group_id, direction, priority) DO NOTHING`,
				rID, projectID, sgID, rule.prio, rule.cidr); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, portID, sgID, projectID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID)
	return err
}

func k3sManagedSecurityGroupName(clusterID string) string {
	if len(clusterID) >= 8 {
		return "k3s-" + strings.ToLower(clusterID[:8])
	}
	return "k3s-" + strings.ToLower(clusterID)
}

func isActiveK3sManagedSecurityGroupTx(ctx context.Context, tx pgx.Tx, projectID, sgName string) (bool, error) {
	if !strings.HasPrefix(sgName, "k3s-") {
		return false, nil
	}
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.k3s_clusters
		WHERE project_id = $1 AND state NOT IN ('deleted', 'deleting')
			AND 'k3s-' || lower(left(id::text, 8)) = $2
	)`, projectID, sgName).Scan(&active)
	return active, err
}

func ensureK3sClusterSecurityGroupForPortTx(ctx context.Context, tx pgx.Tx, projectID, clusterID, clusterName, networkID, portID string) error {
	sgName := k3sManagedSecurityGroupName(clusterID)
	desc := strings.ToValidUTF8("Managed security group for K3s cluster "+clusterName, "")
	if runes := []rune(desc); len(runes) > 256 {
		desc = string(runes[:256])
	}
	newSGID, err := newUUID()
	if err != nil {
		return err
	}
	insTag, err := tx.Exec(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name, description)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, name) DO NOTHING`, newSGID, projectID, sgName, desc)
	if err != nil {
		return err
	}
	var sgID, sgState string
	if err := tx.QueryRow(ctx, `SELECT id::text, state FROM latticeve.security_groups
		WHERE project_id = $1 AND name = $2 FOR UPDATE`, projectID, sgName).Scan(&sgID, &sgState); err != nil {
		return err
	}
	if sgState == "deleting" {
		return nil
	}
	if insTag.RowsAffected() > 0 {
		var v4CIDR, v6CIDR string
		if err := tx.QueryRow(ctx, `SELECT coalesce(v.cidr::cidr::text, n.ipv4_cidr::text, ''), coalesce(n.ipv6_prefix::text, '')
			FROM latticeve.networks n
			LEFT JOIN latticeve.vpcs v ON v.id = n.vpc_id
			WHERE n.id = $1`, networkID).Scan(&v4CIDR, &v6CIDR); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		type sgRuleSpec struct {
			prio      int
			protocol  string
			cidr      string
			portStart *int
			portEnd   *int
		}
		p6443 := 6443
		rules := []sgRuleSpec{
			{10, "tcp", "0.0.0.0/0", &p6443, &p6443},
			{11, "tcp", "::/0", &p6443, &p6443},
		}
		if v4CIDR != "" {
			rules = append(rules, sgRuleSpec{12, "any", v4CIDR, nil, nil})
		}
		if v6CIDR != "" {
			rules = append(rules, sgRuleSpec{13, "any", v6CIDR, nil, nil})
		}
		for _, rule := range rules {
			rID, err := newUUID()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.security_group_rules
				(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, port_start, port_end, managed)
				VALUES ($1, $2, $3, 'ingress', $4, 'allow', $5, $6::cidr, $7, $8, true)
				ON CONFLICT (security_group_id, direction, priority) DO NOTHING`,
				rID, projectID, sgID, rule.prio, rule.protocol, rule.cidr, rule.portStart, rule.portEnd); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, portID, sgID, projectID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID)
	return err
}

func deleteK3sClusterSecurityGroupTx(ctx context.Context, tx pgx.Tx, projectID, clusterID string) error {
	sgName := k3sManagedSecurityGroupName(clusterID)
	_, err := tx.Exec(ctx, `UPDATE latticeve.security_groups sg
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE sg.project_id = $1 AND sg.name = $2 AND sg.state <> 'deleting'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.port_security_groups psg
				JOIN latticeve.network_ports p ON p.id = psg.port_id
				WHERE psg.security_group_id = sg.id AND p.state <> 'deleting'
			)`, projectID, sgName)
	return err
}
