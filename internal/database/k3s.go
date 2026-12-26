package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
)

const k3sClusterColumns = `id::text, project_id::text, network_id::text, name, k3s_version, template_id::text,
	control_plane_offering_id::text, worker_offering_id::text, control_plane_count, worker_count,
	api_endpoint, state, desired_generation, observed_generation, last_error, created_at, updated_at`

func scanK3sCluster(row interface{ Scan(...any) error }) (catalog.K3sCluster, error) {
	var c catalog.K3sCluster
	err := row.Scan(&c.ID, &c.ProjectID, &c.NetworkID, &c.Name, &c.K3sVersion, &c.TemplateID,
		&c.ControlPlaneOfferingID, &c.WorkerOfferingID, &c.ControlPlaneCount, &c.WorkerCount,
		&c.APIEndpoint, &c.State, &c.DesiredGeneration, &c.ObservedGeneration, &c.LastError,
		&c.CreatedAt, &c.UpdatedAt)
	return c, err
}

func (c *Catalog) ListK3sClusters(ctx context.Context, projectID string) ([]catalog.K3sCluster, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
		WHERE project_id = $1 AND state <> 'deleted' ORDER BY name, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.K3sCluster, 0)
	for rows.Next() {
		item, err := scanK3sCluster(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) GetK3sCluster(ctx context.Context, projectID, clusterID string) (catalog.K3sCluster, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	item, err := scanK3sCluster(c.pool.QueryRow(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
		WHERE project_id = $1 AND id = $2 AND state <> 'deleted'`, projectID, clusterID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) ListK3sNodes(ctx context.Context, projectID, clusterID string) ([]catalog.K3sNode, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, cluster_id::text, project_id::text, role, ordinal,
			coalesce(vm_id::text, ''), coalesce(port_id::text, ''), coalesce(host(node_ip), ''),
			k3s_version, state, created_at, updated_at
		FROM latticeve.k3s_nodes
		WHERE project_id = $1 AND cluster_id = $2 AND state <> 'deleted'
		ORDER BY role DESC, ordinal ASC`, projectID, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.K3sNode, 0)
	for rows.Next() {
		var n catalog.K3sNode
		if err := rows.Scan(&n.ID, &n.ClusterID, &n.ProjectID, &n.Role, &n.Ordinal, &n.VMID, &n.PortID,
			&n.NodeIP, &n.K3sVersion, &n.State, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, n)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateK3sCluster(ctx context.Context, actor catalog.Principal, spec catalog.K3sClusterCreateSpec) (catalog.K3sCluster, string, error) {
	name := strings.TrimSpace(spec.Name)
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.NetworkID) ||
		!catalog.ValidUUID(spec.TemplateID) || !catalog.ValidUUID(spec.ControlPlaneOfferingID) || !catalog.ValidUUID(spec.WorkerOfferingID) ||
		!utf8.ValidString(name) || strings.ContainsRune(name, '\x00') || len([]rune(name)) < 1 || len([]rune(name)) > 128 ||
		!k3s.ValidK3sVersion(spec.K3sVersion) ||
		(spec.ControlPlaneCount != 1 && spec.ControlPlaneCount != 3 && spec.ControlPlaneCount != 5) ||
		spec.WorkerCount < 0 || spec.WorkerCount > 100 || len(spec.SSHAuthorizedKeys) > 16 {
		return catalog.K3sCluster{}, "", catalog.ErrInvalidSpecification
	}
	sshKeys := make([]string, 0, len(spec.SSHAuthorizedKeys))
	for _, key := range spec.SSHAuthorizedKeys {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" || len(trimmed) > 2048 || !utf8.ValidString(trimmed) || strings.ContainsAny(trimmed, "\r\n\x00") {
			return catalog.K3sCluster{}, "", catalog.ErrInvalidSpecification
		}
		sshKeys = append(sshKeys, trimmed)
	}

	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return catalog.K3sCluster{}, "", err
	}
	joinToken := base64.RawURLEncoding.EncodeToString(secret[:])
	tokenHash := sha256.Sum256(secret[:])

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, spec.ProjectID); err != nil {
		return catalog.K3sCluster{}, "", err
	}

	var netState string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.NetworkID, spec.ProjectID).Scan(&netState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, "", catalog.ErrNotFound
	}
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	if netState == "deleting" || netState == "error" {
		return catalog.K3sCluster{}, "", catalog.ErrConflict
	}

	var minCPUs int
	var minMem int64
	err = tx.QueryRow(ctx, `SELECT minimum_cpus, minimum_memory_bytes FROM latticeve.templates
		WHERE id = $1 AND state = 'ready' FOR SHARE`, spec.TemplateID).Scan(&minCPUs, &minMem)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, "", catalog.ErrNotFound
	}
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}

	for _, offID := range []string{spec.ControlPlaneOfferingID, spec.WorkerOfferingID} {
		var cpus int
		var mem int64
		err = tx.QueryRow(ctx, `SELECT cpus, memory_bytes FROM latticeve.vm_offerings WHERE id = $1 AND state = 'enabled' FOR SHARE`, offID).Scan(&cpus, &mem)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.K3sCluster{}, "", catalog.ErrNotFound
		}
		if err != nil {
			return catalog.K3sCluster{}, "", err
		}
		if cpus < minCPUs || mem < minMem {
			return catalog.K3sCluster{}, "", catalog.ErrOfferingUnavailable
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	cluster, err := scanK3sCluster(tx.QueryRow(ctx, `INSERT INTO latticeve.k3s_clusters
		(id, project_id, network_id, name, k3s_version, template_id, control_plane_offering_id, worker_offering_id, control_plane_count, worker_count, join_token_hash, join_token, ssh_authorized_keys)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING `+k3sClusterColumns,
		id, spec.ProjectID, spec.NetworkID, name, spec.K3sVersion, spec.TemplateID,
		spec.ControlPlaneOfferingID, spec.WorkerOfferingID, spec.ControlPlaneCount, spec.WorkerCount, tokenHash[:], joinToken, sshKeys))
	if err != nil {
		return catalog.K3sCluster{}, "", mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sCluster{}, "", err
	}
	return cluster, joinToken, nil
}

func (c *Catalog) ScaleOrUpgradeK3sCluster(ctx context.Context, actor catalog.Principal, projectID, clusterID string, spec catalog.K3sClusterScaleSpec) (catalog.K3sCluster, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	if spec.ControlPlaneCount == nil && spec.WorkerCount == nil && strings.TrimSpace(spec.K3sVersion) == "" {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	if spec.ControlPlaneCount != nil && *spec.ControlPlaneCount != 1 && *spec.ControlPlaneCount != 3 && *spec.ControlPlaneCount != 5 {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	if spec.WorkerCount != nil && (*spec.WorkerCount < 0 || *spec.WorkerCount > 100) {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	if spec.K3sVersion != "" && !k3s.ValidK3sVersion(spec.K3sVersion) {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sCluster{}, err
	}
	cur, err := scanK3sCluster(tx.QueryRow(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
		WHERE id = $1 AND project_id = $2 FOR UPDATE`, clusterID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	if cur.State == "deleting" || cur.State == "deleted" {
		return catalog.K3sCluster{}, catalog.ErrInvalidState
	}

	cpCount := cur.ControlPlaneCount
	if spec.ControlPlaneCount != nil {
		cpCount = *spec.ControlPlaneCount
	}
	wCount := cur.WorkerCount
	if spec.WorkerCount != nil {
		wCount = *spec.WorkerCount
	}
	version := cur.K3sVersion
	nextState := "reconciling"
	if spec.K3sVersion != "" && spec.K3sVersion != cur.K3sVersion {
		version = spec.K3sVersion
		nextState = "upgrading"
	}

	updated, err := scanK3sCluster(tx.QueryRow(ctx, `UPDATE latticeve.k3s_clusters
		SET control_plane_count = $3, worker_count = $4, k3s_version = $5,
			state = $6, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
		RETURNING `+k3sClusterColumns, clusterID, projectID, cpCount, wCount, version, nextState))
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sCluster{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteK3sCluster(ctx context.Context, actor catalog.Principal, projectID, clusterID string) (catalog.K3sCluster, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return catalog.K3sCluster{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sCluster{}, err
	}
	cur, err := scanK3sCluster(tx.QueryRow(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
		WHERE id = $1 AND project_id = $2 FOR UPDATE`, clusterID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	if cur.State == "deleting" || cur.State == "deleted" {
		if err := tx.Commit(ctx); err != nil {
			return catalog.K3sCluster{}, err
		}
		return cur, nil
	}
	updated, err := scanK3sCluster(tx.QueryRow(ctx, `UPDATE latticeve.k3s_clusters
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
		RETURNING `+k3sClusterColumns, clusterID, projectID))
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sCluster{}, err
	}
	return updated, nil
}

func (c *Catalog) ListK3sClustersToReconcile(ctx context.Context) ([]k3s.ClusterState, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, network_id::text, name, k3s_version,
			control_plane_count, worker_count, state, desired_generation
		FROM latticeve.k3s_clusters
		WHERE state <> 'deleted' AND (observed_generation < desired_generation OR state IN ('creating', 'reconciling', 'upgrading', 'deleting'))
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	clusters := make([]k3s.ClusterState, 0)
	for rows.Next() {
		var cs k3s.ClusterState
		if err := rows.Scan(&cs.ID, &cs.ProjectID, &cs.NetworkID, &cs.Name, &cs.K3sVersion,
			&cs.ControlPlaneCount, &cs.WorkerCount, &cs.State, &cs.DesiredGeneration); err != nil {
			return nil, err
		}
		clusters = append(clusters, cs)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range clusters {
		nRows, err := c.pool.Query(ctx, `SELECT n.id::text, n.cluster_id::text, n.role, n.ordinal,
				coalesce(n.vm_id::text, ''), coalesce(vm.state, ''), coalesce(host(n.node_ip), ''), n.k3s_version, n.state
			FROM latticeve.k3s_nodes n
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
			WHERE n.cluster_id = $1 AND n.state <> 'deleted'
			ORDER BY n.role DESC, n.ordinal ASC`, clusters[i].ID)
		if err != nil {
			return nil, err
		}
		for nRows.Next() {
			var ns k3s.NodeState
			if err := nRows.Scan(&ns.ID, &ns.ClusterID, &ns.Role, &ns.Ordinal, &ns.VMID, &ns.VMState, &ns.NodeIP, &ns.K3sVersion, &ns.State); err != nil {
				nRows.Close()
				return nil, err
			}
			clusters[i].Nodes = append(clusters[i].Nodes, ns)
		}
		if err := nRows.Err(); err != nil {
			nRows.Close()
			return nil, err
		}
		nRows.Close()
	}
	return clusters, nil
}

func (c *Catalog) ProvisionK3sNode(ctx context.Context, clusterID, role string, ordinal int) (k3s.NodeState, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return k3s.NodeState{}, err
	}
	defer tx.Rollback(context.Background())

	var projectID, networkID, clusterName, version, templateID, cpOffID, wOffID, joinToken string
	var sshKeys []string
	err = tx.QueryRow(ctx, `SELECT project_id::text, network_id::text, name, k3s_version, template_id::text,
			control_plane_offering_id::text, worker_offering_id::text, join_token, ssh_authorized_keys
		FROM latticeve.k3s_clusters WHERE id = $1 FOR UPDATE`, clusterID).
		Scan(&projectID, &networkID, &clusterName, &version, &templateID, &cpOffID, &wOffID, &joinToken, &sshKeys)
	if err != nil {
		return k3s.NodeState{}, err
	}

	var existingID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.k3s_nodes WHERE cluster_id = $1 AND role = $2 AND ordinal = $3 AND state <> 'deleted'`,
		clusterID, role, ordinal).Scan(&existingID)
	if err == nil {
		return k3s.NodeState{ID: existingID, ClusterID: clusterID, Role: role, Ordinal: ordinal, State: "provisioning"}, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return k3s.NodeState{}, err
	}

	offeringID := wOffID
	if role == "server" {
		offeringID = cpOffID
	}
	var cpus int
	var memBytes, diskBytes int64
	if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1`, offeringID).
		Scan(&cpus, &memBytes, &diskBytes); err != nil {
		return k3s.NodeState{}, err
	}

	var usedInst, usedCPUs, usedMem, usedDisk int64
	if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(cpus),0), coalesce(sum(memory_bytes),0), coalesce(sum(root_disk_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).
		Scan(&usedInst, &usedCPUs, &usedMem, &usedDisk); err != nil {
		return k3s.NodeState{}, err
	}
	limits := make(map[string]int64)
	qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, projectID)
	if err != nil {
		return k3s.NodeState{}, err
	}
	for qRows.Next() {
		var r string
		var l int64
		if err := qRows.Scan(&r, &l); err != nil {
			qRows.Close()
			return k3s.NodeState{}, err
		}
		limits[r] = l
	}
	qRows.Close()
	if quotaExceeded(limits, "instances", usedInst, 1) || quotaExceeded(limits, "vcpus", usedCPUs, int64(cpus)) ||
		quotaExceeded(limits, "memory_bytes", usedMem, memBytes) || quotaExceeded(limits, "storage_bytes", usedDisk, diskBytes) {
		return k3s.NodeState{}, catalog.ErrQuotaExceeded
	}

	nodeID, err := newUUID()
	if err != nil {
		return k3s.NodeState{}, err
	}
	vmID, err := newUUID()
	if err != nil {
		return k3s.NodeState{}, err
	}
	portID, err := newUUID()
	if err != nil {
		return k3s.NodeState{}, err
	}

	vmName := fmt.Sprintf("k3s-%s-%s-%d-%s", clusterName, role, ordinal, nodeID[:8])
	if len([]rune(vmName)) > 128 {
		vmName = string([]rune(vmName)[:128])
	}
	mac := deterministicPortMAC("latticeve-k3s-" + nodeID)
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address)
		VALUES ($1, $2, $3, 'k3s_node', $4, $5::macaddr)`, portID, projectID, networkID, nodeID, mac); err != nil {
		return k3s.NodeState{}, err
	}
	nodeIP, prefixBits, gateway, err := allocateAutoPortIPInTx(ctx, tx, projectID, networkID, portID)
	if err != nil {
		return k3s.NodeState{}, err
	}
	var netCfg string
	if nodeIP != "" {
		netCfg = renderCloudInitNetworkConfig(mac, nodeIP, prefixBits, gateway)
	}
	var userData string
	if joinToken != "" {
		isInit := role == "server" && ordinal == 0
		var serverURL string
		var sans []string
		if isInit && nodeIP != "" {
			sans = []string{nodeIP}
		} else if !isInit {
			var server0IP string
			if err := tx.QueryRow(ctx, `SELECT coalesce(host(node_ip), '') FROM latticeve.k3s_nodes
				WHERE cluster_id = $1 AND role = 'server' AND ordinal = 0 AND state <> 'deleted' LIMIT 1`, clusterID).Scan(&server0IP); err == nil && server0IP != "" {
				serverURL = "https://" + server0IP + ":6443"
			}
		}
		if isInit || serverURL != "" {
			rendered, err := k3s.RenderCloudInitUserData(k3s.NodeBootstrapSpec{
				ClusterName:       clusterName,
				NodeName:          vmName,
				Role:              role,
				K3sVersion:        version,
				ServerURL:         serverURL,
				JoinToken:         joinToken,
				NodeIP:            nodeIP,
				IsInitServer:      isInit,
				SANs:              sans,
				SSHAuthorizedKeys: sshKeys,
			})
			if err != nil {
				return k3s.NodeState{}, err
			}
			userData = string(rendered)
		}
	}

	vmName = strings.TrimSpace(vmName)
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, cloud_init_user_data, cloud_init_network_config)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		vmID, projectID, vmName, templateID, offeringID, cpus, memBytes, diskBytes, userData, netCfg); err != nil {
		return k3s.NodeState{}, err
	}
	reqJSON, _ := json.Marshal(struct {
		ClusterID string `json:"cluster_id"`
		NodeID    string `json:"node_id"`
	}{clusterID, nodeID})
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      projectID,
		ResourceID:     vmID,
		Action:         "create",
		IdempotencyKey: "k3s-node-create:" + nodeID,
		Request:        reqJSON,
	})
	if err != nil {
		return k3s.NodeState{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation = 1 WHERE id = $1`, job.ID); err != nil {
		return k3s.NodeState{}, err
	}

	var nodeIPArg any
	if nodeIP != "" {
		nodeIPArg = nodeIP
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.k3s_nodes (id, cluster_id, project_id, role, ordinal, vm_id, port_id, node_ip, k3s_version, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9, 'provisioning')`,
		nodeID, clusterID, projectID, role, ordinal, vmID, portID, nodeIPArg, version); err != nil {
		return k3s.NodeState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return k3s.NodeState{}, err
	}
	return k3s.NodeState{
		ID: nodeID, ClusterID: clusterID, Role: role, Ordinal: ordinal,
		VMID: vmID, VMState: "queued", NodeIP: nodeIP, K3sVersion: version, State: "provisioning",
	}, nil
}

func (c *Catalog) StartK3sNodeVM(ctx context.Context, nodeID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, vmID, vmState string
	var desiredGen int64
	err = tx.QueryRow(ctx, `SELECT n.project_id::text, vm.id::text, vm.state, vm.desired_generation
		FROM latticeve.k3s_nodes n JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.id = $1 FOR UPDATE OF vm`, nodeID).Scan(&projectID, &vmID, &vmState, &desiredGen)
	if err != nil || vmState != "stopped" {
		return err
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.jobs WHERE project_id=$1 AND resource_id=$2 AND status IN ('queued','running'))`, projectID, vmID).Scan(&active); err != nil || active {
		return err
	}
	nextGen := desiredGen + 1
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'provisioning', desired_generation = $2, updated_at = now() WHERE id = $1`, vmID, nextGen); err != nil {
		return err
	}
	reqJSON, _ := json.Marshal(struct {
		Action string `json:"action"`
	}{"start"})
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      projectID,
		ResourceID:     vmID,
		Action:         "start",
		IdempotencyKey: fmt.Sprintf("k3s-node-start:%s:%d", nodeID, nextGen),
		Request:        reqJSON,
	})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation = $2 WHERE id = $1`, job.ID, nextGen); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) DeleteK3sNode(ctx context.Context, nodeID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, vmID, portID, vmState, nodeState string
	var desiredGen, observedGen int64
	err = tx.QueryRow(ctx, `SELECT n.project_id::text, coalesce(n.vm_id::text, ''), coalesce(n.port_id::text, ''), n.state,
			coalesce(vm.state, 'deleted'), coalesce(vm.desired_generation, 0), coalesce(vm.observed_generation, 0)
		FROM latticeve.k3s_nodes n LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.id = $1 FOR UPDATE OF n`, nodeID).
		Scan(&projectID, &vmID, &portID, &nodeState, &vmState, &desiredGen, &observedGen)
	if errors.Is(err, pgx.ErrNoRows) || nodeState == "deleted" {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleting', updated_at = clock_timestamp() WHERE id = $1`, nodeID); err != nil {
		return err
	}
	if portID != "" {
		_, _ = tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now() WHERE id = $1 AND state <> 'deleting'`, portID)
	}
	if vmState == "deleted" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleted', updated_at = clock_timestamp() WHERE id = $1`, nodeID); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if vmID != "" && (vmState == "stopped" || vmState == "running" || (vmState == "error" && observedGen == desiredGen)) {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.jobs WHERE project_id=$1 AND resource_id=$2 AND status IN ('queued','running'))`, projectID, vmID).Scan(&active); err != nil {
			return err
		}
		if !active {
			nextGen := desiredGen + 1
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'deleting', desired_generation = $2, updated_at = now() WHERE id = $1`, vmID, nextGen); err != nil {
				return err
			}
			reqJSON, _ := json.Marshal(struct {
				Action string `json:"action"`
			}{"delete"})
			job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
				ProjectID:      projectID,
				ResourceID:     vmID,
				Action:         "delete",
				IdempotencyKey: fmt.Sprintf("k3s-node-delete:%s:%d", nodeID, nextGen),
				Request:        reqJSON,
			})
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation = $2 WHERE id = $1`, job.ID, nextGen); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func (c *Catalog) SyncK3sClusterState(ctx context.Context, clusterID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var state string
	var cpCount, wCount int
	var desiredGen int64
	err = tx.QueryRow(ctx, `SELECT state, control_plane_count, worker_count, desired_generation
		FROM latticeve.k3s_clusters WHERE id = $1 FOR UPDATE`, clusterID).
		Scan(&state, &cpCount, &wCount, &desiredGen)
	if err != nil {
		return err
	}

	rows, err := tx.Query(ctx, `SELECT n.id::text, n.role, n.ordinal, n.state, coalesce(vm.state, 'deleted'), coalesce(host(n.node_ip), '')
		FROM latticeve.k3s_nodes n LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.cluster_id = $1 AND n.state <> 'deleted'`, clusterID)
	if err != nil {
		return err
	}
	type nodeSync struct {
		id, role, nState, vmState, ip string
		ord                           int
	}
	var nodes []nodeSync
	for rows.Next() {
		var ns nodeSync
		if err := rows.Scan(&ns.id, &ns.role, &ns.ord, &ns.nState, &ns.vmState, &ns.ip); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, ns)
	}
	rows.Close()

	var apiEndpoint string
	var anyError bool
	activeCount, readyCount := 0, 0
	for _, ns := range nodes {
		target := ns.nState
		switch ns.vmState {
		case "deleted":
			target = "deleted"
		case "error":
			target = "error"
			anyError = true
		case "running":
			target = "ready"
			readyCount++
		case "queued", "provisioning", "stopped":
			if target != "deleting" {
				target = "provisioning"
			}
		}
		if target != "deleted" {
			activeCount++
		}
		if ns.role == "server" && ns.ord == 0 && ns.ip != "" {
			apiEndpoint = "https://" + ns.ip + ":6443"
		}
		if target != ns.nState {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = $2, updated_at = clock_timestamp() WHERE id = $1`, ns.id, target); err != nil {
				return err
			}
		}
	}

	if state == "deleting" {
		if activeCount == 0 {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
				SET state = 'deleted', observed_generation = $2, updated_at = clock_timestamp() WHERE id = $1`, clusterID, desiredGen); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}

	if anyError {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'error', api_endpoint = $2, updated_at = clock_timestamp() WHERE id = $1`,
			clusterID, apiEndpoint); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	wantNodes := cpCount + wCount
	if readyCount == wantNodes && activeCount == wantNodes {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
			SET state = 'ready', api_endpoint = $2, observed_generation = $3, updated_at = clock_timestamp()
			WHERE id = $1`, clusterID, apiEndpoint, desiredGen); err != nil {
			return err
		}
	} else if apiEndpoint != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters SET api_endpoint = $2, updated_at = clock_timestamp() WHERE id = $1`,
			clusterID, apiEndpoint); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
