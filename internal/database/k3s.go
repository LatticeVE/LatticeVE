package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
)

const k3sClusterColumns = `id::text, project_id::text, network_id::text, coalesce(storage_pool_id::text, ''), name, runtime, architecture, cni, k3s_version, template_id::text,
	control_plane_offering_id::text, worker_offering_id::text, control_plane_count, worker_count,
	autoscale_enabled, min_workers, max_workers, scale_up_cpu_percent, scale_down_cpu_percent, cooldown_seconds, last_scaled_at, last_scale_reason,
	auto_upgrade_enabled, upgrade_channel, last_upgraded_at,
	auto_heal_enabled, last_healed_at,
	api_endpoint, kubeconfig_yaml <> '', state, desired_generation, observed_generation, last_error, created_at, updated_at`

func scanK3sCluster(row interface{ Scan(...any) error }) (catalog.K3sCluster, error) {
	var c catalog.K3sCluster
	err := row.Scan(&c.ID, &c.ProjectID, &c.NetworkID, &c.StoragePoolID, &c.Name, &c.Runtime, &c.Architecture, &c.CNI, &c.K3sVersion, &c.TemplateID,
		&c.ControlPlaneOfferingID, &c.WorkerOfferingID, &c.ControlPlaneCount, &c.WorkerCount,
		&c.AutoscaleEnabled, &c.MinWorkers, &c.MaxWorkers, &c.ScaleUpCPUPercent, &c.ScaleDownCPUPercent, &c.CooldownSeconds, &c.LastScaledAt, &c.LastScaleReason,
		&c.AutoUpgradeEnabled, &c.UpgradeChannel, &c.LastUpgradedAt,
		&c.AutoHealEnabled, &c.LastHealedAt,
		&c.APIEndpoint, &c.KubeconfigReady, &c.State, &c.DesiredGeneration, &c.ObservedGeneration, &c.LastError,
		&c.CreatedAt, &c.UpdatedAt)
	return c, err
}

func (c *Catalog) encryptK3sText(ctx context.Context, plaintext string) (string, error) {
	return encryptScopedText("k3s_cluster", "k3s_clusters:text", plaintext)
}

func (c *Catalog) decryptK3sText(ctx context.Context, stored string) (string, error) {
	return decryptScopedText("k3s_cluster", "k3s_clusters:text", stored, true)
}

func (c *Catalog) encryptK3sClusterField(clusterID, field, plaintext string) (string, error) {
	return encryptScopedText("k3s_cluster", "k3s_clusters:"+field+":"+clusterID, plaintext)
}

func (c *Catalog) decryptK3sClusterField(clusterID, field, stored string) (string, error) {
	return decryptScopedText("k3s_cluster", "k3s_clusters:"+field+":"+clusterID, stored, true)
}

type k3sProjectQuotaState struct {
	limits     map[string]int64
	usedInst   int64
	usedCPUs   int64
	usedMemory int64
	usedDisk   int64
}

func lockK3sProjectQuotaTx(ctx context.Context, tx pgx.Tx, projectID string) (k3sProjectQuotaState, error) {
	var state k3sProjectQuotaState
	if err := lockProjectQuotaTx(ctx, tx, projectID); err != nil {
		return state, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(cpus),0), coalesce(sum(memory_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).
		Scan(&state.usedInst, &state.usedCPUs, &state.usedMemory); err != nil {
		return state, err
	}
	usedDisk, err := storageUsedBytesTx(ctx, tx, projectID)
	if err != nil {
		return state, err
	}
	state.usedDisk = usedDisk
	state.limits = make(map[string]int64)
	qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, projectID)
	if err != nil {
		return state, err
	}
	for qRows.Next() {
		var resource string
		var limit int64
		if err := qRows.Scan(&resource, &limit); err != nil {
			qRows.Close()
			return state, err
		}
		state.limits[resource] = limit
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return state, err
	}
	qRows.Close()
	return state, nil
}

func (q k3sProjectQuotaState) check(addInst, addCPUs, addMemory, addDisk int64) error {
	if err := quotaExceededErr(q.limits, "instances", q.usedInst, addInst); err != nil {
		return err
	}
	if err := quotaExceededErr(q.limits, "vcpus", q.usedCPUs, addCPUs); err != nil {
		return err
	}
	if err := quotaExceededErr(q.limits, "memory_bytes", q.usedMemory, addMemory); err != nil {
		return err
	}
	if err := quotaExceededErr(q.limits, "storage_bytes", q.usedDisk, addDisk); err != nil {
		return err
	}
	return nil
}

func (q k3sProjectQuotaState) exceeds(addInst, addCPUs, addMemory, addDisk int64) bool {
	return q.check(addInst, addCPUs, addMemory, addDisk) != nil
}

func validateK3sAutoscaleSettings(autoEnabled bool, wCount, minW, maxW, upCPU, downCPU, cooldown int) error {
	if minW < 0 {
		return fmt.Errorf("%w: min_workers (%d) must be >= 0", catalog.ErrInvalidSpecification, minW)
	}
	if maxW < minW {
		return fmt.Errorf("%w: max_workers (%d) must be >= min_workers (%d)", catalog.ErrInvalidSpecification, maxW, minW)
	}
	if maxW > 100 {
		return fmt.Errorf("%w: max_workers (%d) must be <= 100", catalog.ErrInvalidSpecification, maxW)
	}
	if upCPU < 1 || upCPU > 100 {
		return fmt.Errorf("%w: scale_up_cpu_percent (%d) must be between 1 and 100", catalog.ErrInvalidSpecification, upCPU)
	}
	if downCPU < 0 || downCPU >= upCPU {
		return fmt.Errorf("%w: scale_down_cpu_percent (%d) must be >= 0 and less than scale_up_cpu_percent (%d)", catalog.ErrInvalidSpecification, downCPU, upCPU)
	}
	if cooldown < 0 {
		return fmt.Errorf("%w: cooldown_seconds (%d) must be >= 0", catalog.ErrInvalidSpecification, cooldown)
	}
	if autoEnabled && (wCount < minW || wCount > maxW) {
		return fmt.Errorf("%w: worker_count (%d) must be between min_workers (%d) and max_workers (%d) when autoscaling is enabled", catalog.ErrInvalidSpecification, wCount, minW, maxW)
	}
	return nil
}

func (c *Catalog) ListK3sClusters(ctx context.Context, projectID string) ([]catalog.K3sCluster, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	var (
		rows pgx.Rows
		err  error
	)
	window := c.deletedVisibilityWindow()
	switch {
	case catalog.IncludeDeleted(ctx):
		rows, err = c.pool.Query(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
			WHERE project_id = $1 ORDER BY name, id`, projectID)
	case window <= 0:
		rows, err = c.pool.Query(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
			WHERE project_id = $1 AND state <> 'deleted' ORDER BY name, id`, projectID)
	default:
		rows, err = c.pool.Query(ctx, `SELECT `+k3sClusterColumns+` FROM latticeve.k3s_clusters
			WHERE project_id = $1 AND (state <> 'deleted' OR updated_at >= clock_timestamp() - make_interval(secs => $2::double precision))
			ORDER BY name, id`, projectID, window.Seconds())
	}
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
	rows, err := c.pool.Query(ctx, `SELECT n.id::text, n.cluster_id::text, n.project_id::text, n.role, n.ordinal,
			coalesce(vm.name, ''), coalesce(n.vm_id::text, ''), coalesce(n.port_id::text, ''), coalesce(host(n.node_ip), ''),
			n.k3s_version, n.state, coalesce(vm.state, ''), n.health_state, n.health_reason, n.health_checked_at,
			coalesce(n.node_pool_id::text, ''), coalesce(np.name, ''),
			n.replace_requested_at, n.replace_reason, n.created_at, n.updated_at
		FROM latticeve.k3s_nodes n
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		LEFT JOIN latticeve.k3s_node_pools np ON np.id = n.node_pool_id
		WHERE n.project_id = $1 AND n.cluster_id = $2 AND n.state <> 'deleted'
		ORDER BY n.role DESC, coalesce(np.name, '') ASC, n.ordinal ASC`, projectID, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.K3sNode, 0)
	for rows.Next() {
		var n catalog.K3sNode
		if err := rows.Scan(&n.ID, &n.ClusterID, &n.ProjectID, &n.Role, &n.Ordinal, &n.NodeName, &n.VMID, &n.PortID,
			&n.NodeIP, &n.K3sVersion, &n.State, &n.VMState, &n.HealthState, &n.HealthReason, &n.HealthCheckedAt,
			&n.NodePoolID, &n.NodePoolName,
			&n.ReplaceRequestedAt, &n.ReplaceReason, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, n)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateK3sCluster(ctx context.Context, actor catalog.Principal, spec catalog.K3sClusterCreateSpec) (catalog.K3sCluster, string, error) {
	name := strings.TrimSpace(spec.Name)
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.NetworkID) ||
		(spec.TemplateID != "" && !catalog.ValidUUID(spec.TemplateID)) || !catalog.ValidUUID(spec.ControlPlaneOfferingID) || !catalog.ValidUUID(spec.WorkerOfferingID) ||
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
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: network not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	if netState == "deleting" || netState == "error" {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: network is in state %q and cannot be used for a new cluster", catalog.ErrConflict, netState)
	}

	runtime := strings.TrimSpace(spec.Runtime)
	if runtime != "" && runtime != "firecracker" && runtime != "libvirt" {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: runtime must be firecracker or libvirt", catalog.ErrInvalidSpecification)
	}
	arch := strings.TrimSpace(spec.Architecture)
	if arch != "" && arch != "amd64" && arch != "arm64" {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: architecture must be amd64 or arm64", catalog.ErrInvalidSpecification)
	}
	if spec.TemplateID == "" {
		if runtime == "" {
			runtime = "firecracker"
		}
		if runtime != "firecracker" {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: template_id is required when runtime is %q (automatic image resolution only applies to official firecracker images)", catalog.ErrK3sImageUnavailable, runtime)
		}
		if arch == "" {
			arch = "amd64"
		}
		tpl, resolveErr := resolveOfficialK3sTemplateRow(ctx, tx, spec.K3sVersion, "firecracker_ext4", arch)
		if errors.Is(resolveErr, pgx.ErrNoRows) {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: no ready official K3s image found for version %s (%s, firecracker_ext4); import it from the K3s catalog first", catalog.ErrK3sImageUnavailable, spec.K3sVersion, arch)
		}
		if resolveErr != nil {
			return catalog.K3sCluster{}, "", resolveErr
		}
		spec.TemplateID = tpl.ID
	}

	var minCPUs int
	var minMem int64
	var tplFormat, tplArch string
	var tplOfficial bool
	var tplK3sVersion string
	err = tx.QueryRow(ctx, `SELECT minimum_cpus, minimum_memory_bytes, format, architecture, official_k3s, k3s_version FROM latticeve.templates
		WHERE id = $1 AND state = 'ready' AND (project_id IS NULL OR project_id = $2) FOR SHARE`, spec.TemplateID, spec.ProjectID).Scan(&minCPUs, &minMem, &tplFormat, &tplArch, &tplOfficial, &tplK3sVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: template not found or not in ready state", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	if arch == "" {
		arch = tplArch
	}
	if arch == "" {
		arch = "amd64"
	}
	if tplArch != "" && arch != tplArch {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: template architecture %q does not match requested cluster architecture %q", catalog.ErrOfferingUnavailable, tplArch, arch)
	}
	if tplOfficial && tplK3sVersion != "" && tplK3sVersion != spec.K3sVersion {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: selected official template is built for K3s %s, not %s", catalog.ErrTemplateVersionMismatch, tplK3sVersion, spec.K3sVersion)
	}
	if runtime == "" {
		if tplFormat == "firecracker_ext4" {
			runtime = "firecracker"
		} else {
			runtime = "libvirt"
		}
	}
	if (runtime == "firecracker" && tplFormat != "firecracker_ext4") || (runtime == "libvirt" && tplFormat != "raw") {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: template format %q is incompatible with runtime %q", catalog.ErrOfferingUnavailable, tplFormat, runtime)
	}

	cni := strings.TrimSpace(spec.CNI)
	if cni == "" {
		cni = "cilium"
	}
	if cni != "cilium" && cni != "flannel" {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: cni must be cilium or flannel", catalog.ErrInvalidSpecification)
	}

	var cbSecret [32]byte
	if _, err := rand.Read(cbSecret[:]); err != nil {
		return catalog.K3sCluster{}, "", err
	}
	callbackToken := base64.RawURLEncoding.EncodeToString(cbSecret[:])
	callbackHash := sha256.Sum256([]byte(callbackToken))
	encryptedJoinToken, err := c.encryptK3sText(ctx, joinToken)
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	encryptedCallbackToken, err := c.encryptK3sText(ctx, callbackToken)
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	if len(spec.SSHKeyIDs) > 0 {
		pubKeys, err := resolveProjectSSHKeys(ctx, tx, spec.ProjectID, spec.SSHKeyIDs)
		if err != nil {
			return catalog.K3sCluster{}, "", err
		}
		spec.SSHAuthorizedKeys = append(append([]string(nil), spec.SSHAuthorizedKeys...), pubKeys...)
		sshKeys = append(sshKeys, pubKeys...)
	}

	for _, item := range []struct {
		label string
		id    string
	}{
		{"control-plane instance type", spec.ControlPlaneOfferingID},
		{"worker instance type", spec.WorkerOfferingID},
	} {
		var cpus int
		var mem int64
		err = tx.QueryRow(ctx, `SELECT cpus, memory_bytes FROM latticeve.vm_offerings
			WHERE id = $1 AND state = 'enabled' AND (project_id IS NULL OR project_id = $2) FOR SHARE`, item.id, spec.ProjectID).Scan(&cpus, &mem)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: %s not found or disabled", catalog.ErrNotFound, item.label)
		}
		if err != nil {
			return catalog.K3sCluster{}, "", err
		}
		if cpus < minCPUs {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: %s provides %d vCPU(s), but template requires at least %d", catalog.ErrOfferingUnavailable, item.label, cpus, minCPUs)
		}
		if mem < minMem {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: %s provides %s memory, but template requires at least %s", catalog.ErrOfferingUnavailable, item.label, formatHumanBytes(mem), formatHumanBytes(minMem))
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.K3sCluster{}, "", err
	}
	var poolPtr *string
	if strings.TrimSpace(spec.StoragePoolID) != "" {
		if !catalog.ValidUUID(spec.StoragePoolID) {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: storage_pool_id must be a valid UUID", catalog.ErrInvalidSpecification)
		}
		var poolState string
		if err := tx.QueryRow(ctx, `SELECT state FROM latticeve.storage_pools WHERE id = $1 FOR SHARE`, spec.StoragePoolID).Scan(&poolState); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.K3sCluster{}, "", fmt.Errorf("%w: storage pool not found", catalog.ErrNotFound)
			}
			return catalog.K3sCluster{}, "", err
		}
		if poolState != "enabled" {
			return catalog.K3sCluster{}, "", fmt.Errorf("%w: storage pool is in state %q and must be enabled", catalog.ErrConflict, poolState)
		}
		p := spec.StoragePoolID
		poolPtr = &p
	}
	minW := 0
	if spec.MinWorkers != nil {
		minW = *spec.MinWorkers
	}
	maxW := 5
	if spec.MaxWorkers != nil {
		maxW = *spec.MaxWorkers
	} else if spec.WorkerCount > maxW {
		maxW = spec.WorkerCount
	}
	upCPU := 80
	if spec.ScaleUpCPUPercent != nil {
		upCPU = *spec.ScaleUpCPUPercent
	}
	downCPU := 25
	if spec.ScaleDownCPUPercent != nil {
		downCPU = *spec.ScaleDownCPUPercent
	}
	cooldown := 300
	if spec.CooldownSeconds != nil {
		cooldown = *spec.CooldownSeconds
	}
	if err := validateK3sAutoscaleSettings(spec.AutoscaleEnabled, spec.WorkerCount, minW, maxW, upCPU, downCPU, cooldown); err != nil {
		return catalog.K3sCluster{}, "", err
	}

	upgradeChannel := strings.TrimSpace(spec.UpgradeChannel)
	if upgradeChannel == "" {
		upgradeChannel = "stable"
	}
	if !k3s.ValidUpgradeChannel(upgradeChannel) {
		return catalog.K3sCluster{}, "", fmt.Errorf("%w: upgrade_channel must be stable, latest, or patch", catalog.ErrInvalidSpecification)
	}

	cluster, err := scanK3sCluster(tx.QueryRow(ctx, `INSERT INTO latticeve.k3s_clusters
		(id, project_id, network_id, storage_pool_id, name, runtime, architecture, cni, k3s_version, template_id, control_plane_offering_id, worker_offering_id, control_plane_count, worker_count, autoscale_enabled, min_workers, max_workers, scale_up_cpu_percent, scale_down_cpu_percent, cooldown_seconds, auto_upgrade_enabled, upgrade_channel, auto_heal_enabled, join_token_hash, join_token, ssh_authorized_keys, callback_token, callback_token_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
		RETURNING `+k3sClusterColumns,
		id, spec.ProjectID, spec.NetworkID, poolPtr, name, runtime, arch, cni, spec.K3sVersion, spec.TemplateID,
		spec.ControlPlaneOfferingID, spec.WorkerOfferingID, spec.ControlPlaneCount, spec.WorkerCount,
		spec.AutoscaleEnabled, minW, maxW, upCPU, downCPU, cooldown,
		spec.AutoUpgradeEnabled, upgradeChannel, spec.AutoHealEnabled,
		tokenHash[:], encryptedJoinToken, sshKeys, encryptedCallbackToken, callbackHash[:]))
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
		return catalog.K3sCluster{}, fmt.Errorf("%w: project_id and cluster_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	spec.K3sVersion = strings.TrimSpace(spec.K3sVersion)
	spec.TemplateID = strings.TrimSpace(spec.TemplateID)
	spec.UpgradeChannel = strings.TrimSpace(spec.UpgradeChannel)
	if spec.ControlPlaneCount == nil && spec.WorkerCount == nil && spec.K3sVersion == "" &&
		spec.TemplateID == "" &&
		spec.AutoscaleEnabled == nil && spec.MinWorkers == nil && spec.MaxWorkers == nil &&
		spec.ScaleUpCPUPercent == nil && spec.ScaleDownCPUPercent == nil && spec.CooldownSeconds == nil &&
		spec.AutoUpgradeEnabled == nil && spec.UpgradeChannel == "" && spec.AutoHealEnabled == nil {
		return catalog.K3sCluster{}, fmt.Errorf("%w: at least one cluster field must be provided", catalog.ErrInvalidSpecification)
	}
	if spec.ControlPlaneCount != nil && *spec.ControlPlaneCount != 1 && *spec.ControlPlaneCount != 3 && *spec.ControlPlaneCount != 5 {
		return catalog.K3sCluster{}, fmt.Errorf("%w: control_plane_count must be 1, 3, or 5", catalog.ErrInvalidSpecification)
	}
	if spec.WorkerCount != nil && (*spec.WorkerCount < 0 || *spec.WorkerCount > 100) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: worker_count must be between 0 and 100", catalog.ErrInvalidSpecification)
	}
	if spec.K3sVersion != "" && !k3s.ValidK3sVersion(spec.K3sVersion) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: k3s_version %q is invalid (expected e.g. v1.32.1+k3s1)", catalog.ErrInvalidSpecification, spec.K3sVersion)
	}
	if spec.TemplateID != "" && !catalog.ValidUUID(spec.TemplateID) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: template_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if spec.UpgradeChannel != "" && !k3s.ValidUpgradeChannel(spec.UpgradeChannel) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: upgrade_channel must be stable, latest, or patch", catalog.ErrInvalidSpecification)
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
		return catalog.K3sCluster{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	if cur.State == "deleting" || cur.State == "deleted" {
		return catalog.K3sCluster{}, fmt.Errorf("%w: cannot modify k3s cluster while in state %q", catalog.ErrInvalidState, cur.State)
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
	nextTemplateID := cur.TemplateID
	nextState := cur.State
	nextGen := cur.DesiredGeneration
	if spec.TemplateID != "" && (spec.K3sVersion == "" || spec.K3sVersion == cur.K3sVersion) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: template_id can only be changed when upgrading to a new k3s_version (current version is %s)", catalog.ErrInvalidSpecification, cur.K3sVersion)
	}
	if spec.ControlPlaneCount != nil || spec.WorkerCount != nil || (spec.K3sVersion != "" && spec.K3sVersion != cur.K3sVersion) {
		nextState = "reconciling"
		nextGen++
	}
	if cur.State == "upgrading" && (cpCount != cur.ControlPlaneCount || wCount != cur.WorkerCount) {
		return catalog.K3sCluster{}, fmt.Errorf("%w: cannot scale cluster nodes while an upgrade is in progress", catalog.ErrInvalidState)
	}
	if spec.K3sVersion != "" && spec.K3sVersion != cur.K3sVersion {
		if cur.State == "upgrading" {
			return catalog.K3sCluster{}, fmt.Errorf("%w: cluster is already upgrading", catalog.ErrInvalidState)
		}
		if err := k3s.ValidateK3sUpgrade(cur.K3sVersion, spec.K3sVersion); err != nil {
			return catalog.K3sCluster{}, fmt.Errorf("%w: %w", catalog.ErrInvalidSpecification, err)
		}
		targetTemplate, err := resolveK3sUpgradeTemplateTx(ctx, tx, projectID, clusterID, spec.K3sVersion, spec.TemplateID)
		if err != nil {
			return catalog.K3sCluster{}, err
		}
		if err := advanceK3sNodePoolsForUpgradeTx(ctx, tx, projectID, clusterID, spec.K3sVersion, cur.Runtime, cur.Architecture, targetTemplate.ID); err != nil {
			return catalog.K3sCluster{}, err
		}
		version = spec.K3sVersion
		nextTemplateID = targetTemplate.ID
		nextState = "upgrading"
	}
	autoUpgrade := cur.AutoUpgradeEnabled
	if spec.AutoUpgradeEnabled != nil {
		autoUpgrade = *spec.AutoUpgradeEnabled
	}
	upgradeChannel := cur.UpgradeChannel
	if spec.UpgradeChannel != "" {
		upgradeChannel = spec.UpgradeChannel
	}
	autoHeal := cur.AutoHealEnabled
	if spec.AutoHealEnabled != nil {
		autoHeal = *spec.AutoHealEnabled
	}
	autoEnabled := cur.AutoscaleEnabled
	if spec.AutoscaleEnabled != nil {
		autoEnabled = *spec.AutoscaleEnabled
	}
	minW := cur.MinWorkers
	if spec.MinWorkers != nil {
		minW = *spec.MinWorkers
	}
	maxW := cur.MaxWorkers
	if spec.MaxWorkers != nil {
		maxW = *spec.MaxWorkers
	}
	upCPU := cur.ScaleUpCPUPercent
	if spec.ScaleUpCPUPercent != nil {
		upCPU = *spec.ScaleUpCPUPercent
	}
	downCPU := cur.ScaleDownCPUPercent
	if spec.ScaleDownCPUPercent != nil {
		downCPU = *spec.ScaleDownCPUPercent
	}
	cooldown := cur.CooldownSeconds
	if spec.CooldownSeconds != nil {
		cooldown = *spec.CooldownSeconds
	}
	if err := validateK3sAutoscaleSettings(autoEnabled, wCount, minW, maxW, upCPU, downCPU, cooldown); err != nil {
		return catalog.K3sCluster{}, err
	}

	additionalCP := cpCount - cur.ControlPlaneCount
	if additionalCP < 0 {
		additionalCP = 0
	}
	additionalWorkers := wCount - cur.WorkerCount
	if additionalWorkers < 0 {
		additionalWorkers = 0
	}
	if additionalCP > 0 || additionalWorkers > 0 {
		var offeringCpus int
		var offeringMem, offeringDisk int64
		var addInstances, addCPUs int64
		var addMemory, addDisk int64
		loadOffering := func(offeringID string) (int, int64, int64, error) {
			var cpus int
			var mem, disk int64
			err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1`, offeringID).
				Scan(&cpus, &mem, &disk)
			return cpus, mem, disk, err
		}
		if additionalCP > 0 {
			offeringCpus, offeringMem, offeringDisk, err = loadOffering(cur.ControlPlaneOfferingID)
			if err != nil {
				return catalog.K3sCluster{}, err
			}
			addInstances += int64(additionalCP)
			addCPUs += int64(additionalCP * offeringCpus)
			addMemory += int64(additionalCP) * offeringMem
			addDisk += int64(additionalCP) * offeringDisk
		}
		if additionalWorkers > 0 {
			offeringCpus, offeringMem, offeringDisk, err = loadOffering(cur.WorkerOfferingID)
			if err != nil {
				return catalog.K3sCluster{}, err
			}
			addInstances += int64(additionalWorkers)
			addCPUs += int64(additionalWorkers * offeringCpus)
			addMemory += int64(additionalWorkers) * offeringMem
			addDisk += int64(additionalWorkers) * offeringDisk
		}
		quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
		if err != nil {
			return catalog.K3sCluster{}, err
		}
		if err := quotaState.check(addInstances, addCPUs, addMemory, addDisk); err != nil {
			return catalog.K3sCluster{}, err
		}
	}

	updated, err := scanK3sCluster(tx.QueryRow(ctx, `UPDATE latticeve.k3s_clusters
		SET control_plane_count = $3, worker_count = $4, k3s_version = $5,
			autoscale_enabled = $6, min_workers = $7, max_workers = $8,
			scale_up_cpu_percent = $9, scale_down_cpu_percent = $10, cooldown_seconds = $11,
			auto_upgrade_enabled = $12, upgrade_channel = $13, auto_heal_enabled = $17,
			state = $14, desired_generation = $15, template_id = $16, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
		RETURNING `+k3sClusterColumns,
		clusterID, projectID, cpCount, wCount, version, autoEnabled, minW, maxW, upCPU, downCPU, cooldown, autoUpgrade, upgradeChannel, nextState, nextGen, nextTemplateID, autoHeal))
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
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_node_pools
		SET state = 'deleting', updated_at = clock_timestamp()
		WHERE cluster_id = $1 AND state NOT IN ('deleting', 'deleted')`, clusterID); err != nil {
		return catalog.K3sCluster{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.load_balancers
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE k3s_cluster_id = $1 AND state <> 'deleting'`, clusterID); err != nil {
		return catalog.K3sCluster{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sCluster{}, err
	}
	return updated, nil
}

func (c *Catalog) ListK3sClustersToReconcile(ctx context.Context) ([]k3s.ClusterState, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, network_id::text, name, k3s_version,
			control_plane_count, worker_count, state, desired_generation, coalesce(kubeconfig_yaml, '')
		FROM latticeve.k3s_clusters
		WHERE state <> 'deleted'
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	clusters := make([]k3s.ClusterState, 0)
	for rows.Next() {
		var cs k3s.ClusterState
		if err := rows.Scan(&cs.ID, &cs.ProjectID, &cs.NetworkID, &cs.Name, &cs.K3sVersion,
			&cs.ControlPlaneCount, &cs.WorkerCount, &cs.State, &cs.DesiredGeneration, &cs.KubeconfigYAML); err != nil {
			return nil, err
		}
		clusters = append(clusters, cs)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	clusterIDs := make([]string, len(clusters))
	byID := make(map[string]int, len(clusters))
	for i := range clusters {
		if clusters[i].KubeconfigYAML != "" {
			decrypted, err := c.decryptK3sText(ctx, clusters[i].KubeconfigYAML)
			if err != nil {
				return nil, err
			}
			clusters[i].KubeconfigYAML = decrypted
		}
		clusterIDs[i] = clusters[i].ID
		byID[clusters[i].ID] = i
	}
	if len(clusterIDs) > 0 {
		nRows, err := c.pool.Query(ctx, `SELECT n.id::text, n.cluster_id::text, coalesce(n.node_pool_id::text, ''), n.role, n.ordinal,
				coalesce(n.vm_id::text, ''), coalesce(vm.state, ''), coalesce(vm.name, ''), coalesce(host(n.node_ip), ''), n.k3s_version, n.state,
				n.replace_requested_at IS NOT NULL
			FROM latticeve.k3s_nodes n
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
			WHERE n.cluster_id = ANY($1::uuid[]) AND n.state <> 'deleted'
			ORDER BY n.cluster_id, n.role DESC, n.ordinal ASC`, clusterIDs)
		if err != nil {
			return nil, err
		}
		for nRows.Next() {
			var ns k3s.NodeState
			if err := nRows.Scan(&ns.ID, &ns.ClusterID, &ns.NodePoolID, &ns.Role, &ns.Ordinal, &ns.VMID, &ns.VMState, &ns.NodeName, &ns.NodeIP, &ns.K3sVersion, &ns.State, &ns.ReplaceRequested); err != nil {
				nRows.Close()
				return nil, err
			}
			if idx, ok := byID[ns.ClusterID]; ok {
				clusters[idx].Nodes = append(clusters[idx].Nodes, ns)
			}
		}
		if err := nRows.Err(); err != nil {
			nRows.Close()
			return nil, err
		}
		nRows.Close()

		pRows, err := c.pool.Query(ctx, `SELECT id::text, cluster_id::text, name, architecture, desired_count, state, labels, taints
			FROM latticeve.k3s_node_pools
			WHERE cluster_id = ANY($1::uuid[]) AND state <> 'deleted'
			ORDER BY cluster_id, name ASC`, clusterIDs)
		if err != nil {
			return nil, err
		}
		for pRows.Next() {
			var ps k3s.NodePoolState
			var labelsRaw, taintsRaw []byte
			if err := pRows.Scan(&ps.ID, &ps.ClusterID, &ps.Name, &ps.Architecture, &ps.DesiredCount, &ps.State, &labelsRaw, &taintsRaw); err != nil {
				pRows.Close()
				return nil, err
			}
			if len(labelsRaw) > 0 {
				_ = json.Unmarshal(labelsRaw, &ps.Labels)
			}
			if len(taintsRaw) > 0 {
				_ = json.Unmarshal(taintsRaw, &ps.Taints)
			}
			if idx, ok := byID[ps.ClusterID]; ok {
				clusters[idx].NodePools = append(clusters[idx].NodePools, ps)
			}
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return nil, err
		}
		pRows.Close()
	}
	return clusters, nil
}

func (c *Catalog) ProvisionK3sNode(ctx context.Context, clusterID, role string, ordinal int) (k3s.NodeState, error) {
	return c.provisionK3sNodeInternal(ctx, clusterID, role, "", ordinal)
}

func (c *Catalog) provisionK3sNodeInternal(ctx context.Context, clusterID, role, poolIDParam string, ordinal int) (k3s.NodeState, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return k3s.NodeState{}, err
	}
	defer tx.Rollback(context.Background())

	var projectID string
	if err := tx.QueryRow(ctx, `SELECT project_id::text FROM latticeve.k3s_clusters WHERE id = $1`, clusterID).Scan(&projectID); err != nil {
		return k3s.NodeState{}, err
	}
	quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
	if err != nil {
		return k3s.NodeState{}, err
	}

	var networkID, poolID, clusterName, runtime, clusterArch, cni, version, templateID, cpOffID, wOffID, joinToken, callbackToken string
	var sshKeys []string
	err = tx.QueryRow(ctx, `SELECT project_id::text, network_id::text, coalesce(storage_pool_id::text, ''), name, runtime, architecture, cni, k3s_version, template_id::text,
			control_plane_offering_id::text, worker_offering_id::text, join_token, ssh_authorized_keys, callback_token
		FROM latticeve.k3s_clusters WHERE id = $1 FOR UPDATE`, clusterID).
		Scan(&projectID, &networkID, &poolID, &clusterName, &runtime, &clusterArch, &cni, &version, &templateID, &cpOffID, &wOffID, &joinToken, &sshKeys, &callbackToken)
	if err != nil {
		return k3s.NodeState{}, err
	}
	joinToken, err = c.decryptK3sText(ctx, joinToken)
	if err != nil {
		return k3s.NodeState{}, err
	}
	callbackToken, err = c.decryptK3sText(ctx, callbackToken)
	if err != nil {
		return k3s.NodeState{}, err
	}

	var (
		poolName         string
		poolOfferingID   string
		poolTemplateID   string
		poolStorageID    string
		nodePoolArg      *string
		nodeLabels       map[string]string
		nodeTaintStrings []string
	)
	nodeArch := clusterArch
	if poolIDParam != "" {
		var labelsRaw, taintsRaw []byte
		if err := tx.QueryRow(ctx, `SELECT name, offering_id::text, architecture, coalesce(template_id::text, ''), coalesce(storage_pool_id::text, ''), labels, taints
			FROM latticeve.k3s_node_pools
			WHERE id = $1::uuid AND cluster_id = $2::uuid AND state <> 'deleted' FOR SHARE`,
			poolIDParam, clusterID).Scan(&poolName, &poolOfferingID, &nodeArch, &poolTemplateID, &poolStorageID, &labelsRaw, &taintsRaw); err != nil {
			return k3s.NodeState{}, err
		}
		if poolTemplateID != "" {
			templateID = poolTemplateID
		} else if runtime == "firecracker" && nodeArch != clusterArch {
			tpl, resolveErr := resolveOfficialK3sTemplateRow(ctx, tx, version, "firecracker_ext4", nodeArch)
			if resolveErr != nil {
				return k3s.NodeState{}, resolveErr
			}
			templateID = tpl.ID
		}
		if poolStorageID != "" {
			poolID = poolStorageID
		}
		var customLabels map[string]string
		var customTaints []catalog.K3sNodeTaint
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &customLabels)
		}
		if len(taintsRaw) > 0 {
			_ = json.Unmarshal(taintsRaw, &customTaints)
		}
		nodeLabels = k3s.EffectivePoolLabels(poolName, customLabels)
		nodeTaintStrings = k3s.FormatNodeTaints(customTaints)
		pCopy := poolIDParam
		nodePoolArg = &pCopy
	}

	var existingID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.k3s_nodes
		WHERE cluster_id = $1 AND role = $2
			AND coalesce(node_pool_id, '00000000-0000-0000-0000-000000000000'::uuid) = coalesce($4::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
			AND ordinal = $3 AND state <> 'deleted'`,
		clusterID, role, ordinal, nodePoolArg).Scan(&existingID)
	if err == nil {
		return k3s.NodeState{ID: existingID, ClusterID: clusterID, NodePoolID: poolIDParam, Role: role, Ordinal: ordinal, State: "provisioning"}, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return k3s.NodeState{}, err
	}

	offeringID := wOffID
	if role == "server" {
		offeringID = cpOffID
	} else if poolOfferingID != "" {
		offeringID = poolOfferingID
	}
	var cpus int
	var memBytes, diskBytes int64
	if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1`, offeringID).
		Scan(&cpus, &memBytes, &diskBytes); err != nil {
		return k3s.NodeState{}, err
	}

	if quotaState.exceeds(1, int64(cpus), memBytes, diskBytes) {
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

	vmName := k3sNodeHostname(clusterName, poolName, role, ordinal, nodeID, runtime)
	mac := deterministicPortMAC("latticeve-k3s-" + nodeID)
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address)
		VALUES ($1, $2, $3, 'k3s_node', $4, $5::macaddr)`, portID, projectID, networkID, nodeID, mac); err != nil {
		return k3s.NodeState{}, err
	}
	if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, projectID, portID); err != nil {
		return k3s.NodeState{}, err
	}
	if err := ensureK3sClusterSecurityGroupForPortTx(ctx, tx, projectID, clusterID, clusterName, networkID, portID); err != nil {
		return k3s.NodeState{}, err
	}
	alloc, err := allocateAutoPortIPsInTx(ctx, tx, projectID, networkID, portID, mac)
	if err != nil {
		return k3s.NodeState{}, err
	}
	nodeIP, prefixBits, gateway := alloc.IPv4, alloc.IPv4Bits, alloc.IPv4GW
	var hasActiveServer bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE cluster_id = $1 AND role = 'server' AND state NOT IN ('deleted', 'deleting'))`, clusterID).Scan(&hasActiveServer); err != nil {
		return k3s.NodeState{}, err
	}
	isInit := role == "server" && !hasActiveServer

	var serverURL string
	if !isInit {
		var serverIP string
		if err := tx.QueryRow(ctx, `SELECT coalesce(host(node_ip), '') FROM latticeve.k3s_nodes
			WHERE cluster_id = $1 AND role = 'server' AND state NOT IN ('deleted', 'deleting') AND node_ip IS NOT NULL
			ORDER BY (k3s_version = $2) DESC, ordinal ASC LIMIT 1`, clusterID, version).Scan(&serverIP); err == nil && serverIP != "" {
			serverURL = "https://" + serverIP + ":6443"
		}
	}

	var userData, netCfg, mmdsJSON, bootArgs string
	if runtime == "firecracker" {
		nodeHost := sanitizeCloudInitHostname(vmName, nodeID)
		mmds := map[string]any{
			"role":        role,
			"token":       joinToken,
			"node_name":   nodeHost,
			"cni":         cni,
			"k3s_version": version,
		}
		if nodeIP != "" {
			mmds["node_ip"] = nodeIP
		}
		if len(nodeLabels) > 0 {
			mmds["node_labels"] = strings.Join(k3s.SortedLabelArgs(nodeLabels), ",")
		}
		if len(nodeTaintStrings) > 0 {
			mmds["node_taints"] = strings.Join(nodeTaintStrings, ",")
		}
		if role == "server" {
			if nodeIP != "" {
				mmds["tls_san"] = nodeIP
			}
			if c.publicURL != "" {
				mmds["callback"] = c.publicURL + "/api/internal/k3s/" + clusterID + "/kubeconfig"
			}
			if c.controllerCAPEM != "" {
				mmds["controller_ca"] = c.controllerCAPEM
			}
			if callbackToken != "" {
				mmds["callback_token"] = callbackToken
			}
			if isInit {
				mmds["init"] = "1"
			} else if serverURL != "" {
				mmds["server"] = serverURL
			}
		} else if serverURL != "" {
			mmds["server"] = serverURL
		}
		if b, err := json.Marshal(mmds); err == nil {
			mmdsJSON = string(b)
		}
		if nodeIP != "" {
			mask := net.CIDRMask(prefixBits, 32)
			netmask := fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
			if nodeArch == "arm64" {
				bootArgs = fmt.Sprintf("console=ttyAMA0 panic=1 init=/sbin/init root=/dev/vda rw ip=%s::%s:%s:%s:eth0:off",
					nodeIP, gateway, netmask, nodeHost)
			} else {
				bootArgs = fmt.Sprintf("console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init root=/dev/vda rw ip=%s::%s:%s:%s:eth0:off",
					nodeIP, gateway, netmask, nodeHost)
			}
		}
	} else {
		if alloc.IPv4 != "" || alloc.IPv6 != "" {
			netCfg = renderCloudInitNetworkConfig(mac, alloc)
		}
		if joinToken != "" {
			var sans []string
			if role == "server" && nodeIP != "" {
				sans = []string{nodeIP}
			}
			if isInit || serverURL != "" {
				spec := k3s.NodeBootstrapSpec{
					ClusterName:       clusterName,
					NodeName:          vmName,
					Role:              role,
					CNI:               cni,
					K3sVersion:        version,
					ServerURL:         serverURL,
					JoinToken:         joinToken,
					NodeIP:            nodeIP,
					IsInitServer:      isInit,
					SANs:              sans,
					SSHAuthorizedKeys: sshKeys,
					NodeLabels:        nodeLabels,
					NodeTaints:        nodeTaintStrings,
				}
				if role == "server" && c.publicURL != "" && callbackToken != "" {
					spec.CallbackURL = c.publicURL + "/api/internal/k3s/" + clusterID + "/kubeconfig"
					spec.CallbackToken = callbackToken
					spec.ControllerCAPEM = c.controllerCAPEM
				}
				rendered, err := k3s.RenderCloudInitUserData(spec)
				if err != nil {
					return k3s.NodeState{}, err
				}
				userData = string(rendered)
			}
		}
	}

	var prefPool *string
	if catalog.ValidUUID(poolID) {
		prefPool = &poolID
	}
	vmName = strings.TrimSpace(vmName)
	storedUserData, err := encryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+vmID, userData)
	if err != nil {
		return k3s.NodeState{}, err
	}
	storedMMDSJSON, err := encryptScopedText("k3s_vm_bootstrap", "virtual_machines:mmds_json:"+vmID, mmdsJSON)
	if err != nil {
		return k3s.NodeState{}, err
	}
	cloudInitEncrypted := storedUserData != "" || storedMMDSJSON != ""
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, cpus, memory_bytes, root_disk_bytes, preferred_storage_pool_id, cloud_init_user_data, cloud_init_network_config, mmds_json, boot_args, cloud_init_encrypted)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		vmID, projectID, vmName, templateID, offeringID, runtime, cpus, memBytes, diskBytes, prefPool, storedUserData, netCfg, storedMMDSJSON, bootArgs, cloudInitEncrypted); err != nil {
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
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.k3s_nodes (id, cluster_id, project_id, node_pool_id, role, ordinal, vm_id, port_id, node_ip, k3s_version, state)
		VALUES ($1, $2, $3, $4::uuid, $5, $6, $7, $8, $9::inet, $10, 'provisioning')`,
		nodeID, clusterID, projectID, nodePoolArg, role, ordinal, vmID, portID, nodeIPArg, version); err != nil {
		return k3s.NodeState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return k3s.NodeState{}, err
	}
	c.notifyTaskQueued("")
	return k3s.NodeState{
		ID: nodeID, ClusterID: clusterID, NodePoolID: poolIDParam, Role: role, Ordinal: ordinal,
		VMID: vmID, VMState: "queued", NodeIP: nodeIP, K3sVersion: version, State: "provisioning",
	}, nil
}

func k3sNodeHostname(clusterName, poolName, role string, ordinal int, nodeID, runtime string) string {
	maxLen := 128
	if runtime == "firecracker" {
		maxLen = 63
	}
	suffix := fmt.Sprintf("-%d-%s", ordinal, nodeID[:min(8, len(nodeID))])
	prefix := "k3s-" + clusterName
	if poolName != "" {
		prefix += "-" + poolName
	} else {
		prefix += "-" + role
	}
	prefixRunes := []rune(prefix)
	maxPrefix := maxLen - len([]rune(suffix))
	if maxPrefix < 4 {
		maxPrefix = 4
	}
	if len(prefixRunes) > maxPrefix {
		prefixRunes = prefixRunes[:maxPrefix]
	}
	host := strings.TrimRight(string(prefixRunes), "-.") + suffix
	if runes := []rune(host); len(runes) > maxLen {
		host = string(runes[:maxLen])
	}
	return host
}

func (c *Catalog) StartK3sNodeVM(ctx context.Context, nodeID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, vmID, vmState, vmHostID string
	var desiredGen int64
	err = tx.QueryRow(ctx, `SELECT n.project_id::text, vm.id::text, vm.state, coalesce(vm.host_id::text, ''), vm.desired_generation
		FROM latticeve.k3s_nodes n JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.id = $1 FOR UPDATE OF vm`, nodeID).Scan(&projectID, &vmID, &vmState, &vmHostID, &desiredGen)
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
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	c.notifyTaskQueued(vmHostID)
	return nil
}

func (c *Catalog) DeleteK3sNode(ctx context.Context, nodeID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, vmID, vmIDFromNode, portID, vmState, vmHostID, nodeState string
	var desiredGen, observedGen int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(vm_id::text, '') FROM latticeve.k3s_nodes WHERE id = $1`, nodeID).Scan(&vmID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	// Lock the VM row before the node row, matching QueueVMAction lock order.
	if vmID != "" {
		err = tx.QueryRow(ctx, `SELECT state, coalesce(host_id::text, ''), desired_generation, observed_generation
			FROM latticeve.virtual_machines WHERE id = $1 FOR UPDATE`, vmID).
			Scan(&vmState, &vmHostID, &desiredGen, &observedGen)
		if errors.Is(err, pgx.ErrNoRows) {
			vmState = "deleted"
			vmHostID = ""
			desiredGen = 0
			observedGen = 0
		} else if err != nil {
			return err
		}
	} else {
		vmState = "deleted"
	}
	err = tx.QueryRow(ctx, `SELECT project_id::text, coalesce(vm_id::text, ''), coalesce(port_id::text, ''), state
		FROM latticeve.k3s_nodes WHERE id = $1 FOR UPDATE`, nodeID).
		Scan(&projectID, &vmIDFromNode, &portID, &nodeState)
	if errors.Is(err, pgx.ErrNoRows) || nodeState == "deleted" {
		return nil
	}
	if err != nil {
		return err
	}
	if vmIDFromNode != vmID {
		if vmIDFromNode != "" {
			return catalog.ErrConflict
		}
		vmID = ""
		vmState = "deleted"
		vmHostID = ""
		desiredGen = 0
		observedGen = 0
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleting', updated_at = clock_timestamp() WHERE id = $1`, nodeID); err != nil {
		return err
	}
	if vmState == "deleted" {
		if portID != "" {
			_, _ = tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now() WHERE id = $1 AND project_id = $2 AND state <> 'deleting'`, portID, projectID)
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleted', port_id = NULL, updated_at = clock_timestamp() WHERE id = $1`, nodeID); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if vmID != "" && (vmState == "error" || vmState == "queued" || vmState == "provisioning") && vmHostID == "" {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.jobs WHERE project_id=$1 AND resource_id=$2 AND status IN ('queued','running'))`, projectID, vmID).Scan(&active); err != nil {
			return err
		}
		if !active {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'deleted', observed_generation = desired_generation, updated_at = now() WHERE id = $1`, vmID); err != nil {
				return err
			}
			var poolID string
			var sizeBytes int64
			err = tx.QueryRow(ctx, `UPDATE latticeve.vm_root_disk_intents
				SET released_at = clock_timestamp()
				WHERE vm_id = $1 AND released_at IS NULL
				RETURNING storage_pool_id::text, size_bytes`, vmID).Scan(&poolID, &sizeBytes)
			if err == nil {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools
					SET reserved_bytes = GREATEST(0, reserved_bytes - $2), updated_at = clock_timestamp()
					WHERE id = $1`, poolID, sizeBytes); err != nil {
					return err
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now()
				WHERE project_id = $2 AND state <> 'deleting' AND (
					(owner_type = 'vm' AND owner_id = $1)
					OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
				)`, vmID, projectID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleted', port_id = NULL, updated_at = clock_timestamp() WHERE id = $1`, nodeID); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
	}
	queuedDelete := false
	if vmID != "" && (vmState == "stopped" || vmState == "running" || vmState == "error" || vmState == "queued" || vmState == "provisioning") {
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
			queuedDelete = true
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if queuedDelete {
		c.notifyTaskQueued(vmHostID)
	}
	return nil
}

func (c *Catalog) RecordK3sReconcileError(ctx context.Context, clusterID, message string) error {
	if !catalog.ValidUUID(clusterID) {
		return catalog.ErrInvalidSpecification
	}
	msg := strings.TrimSpace(message)
	if runes := []rune(msg); len(runes) > 1024 {
		msg = string(runes[:1024])
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET last_error = $2, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state <> 'deleted' AND last_error IS DISTINCT FROM $2`, clusterID, msg)
	return err
}

func (c *Catalog) SyncK3sClusterState(ctx context.Context, clusterID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, state, clusterVersion, currentEndpoint, storedKubeconfig string
	var cpCount, wCount int
	var desiredGen, observedGen int64
	err = tx.QueryRow(ctx, `SELECT project_id::text, state, k3s_version, coalesce(api_endpoint, ''), coalesce(kubeconfig_yaml, ''), control_plane_count, worker_count, desired_generation, observed_generation
		FROM latticeve.k3s_clusters WHERE id = $1 FOR UPDATE`, clusterID).
		Scan(&projectID, &state, &clusterVersion, &currentEndpoint, &storedKubeconfig, &cpCount, &wCount, &desiredGen, &observedGen)
	if err != nil {
		return err
	}
	kubeconfigYAML, err := c.decryptK3sText(ctx, storedKubeconfig)
	if err != nil {
		return err
	}

	rows, err := tx.Query(ctx, `SELECT n.id::text, coalesce(n.node_pool_id::text, ''), n.role, n.ordinal, n.k3s_version, n.state, coalesce(vm.state, 'deleted'), coalesce(host(n.node_ip), ''),
			n.replace_requested_at IS NOT NULL
		FROM latticeve.k3s_nodes n LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.cluster_id = $1 AND n.state <> 'deleted'`, clusterID)
	if err != nil {
		return err
	}
	type nodeSync struct {
		id, poolID, role, ver, nState, vmState, ip string
		ord                                        int
		replaceRequested                           bool
	}
	var nodes []nodeSync
	for rows.Next() {
		var ns nodeSync
		if err := rows.Scan(&ns.id, &ns.poolID, &ns.role, &ns.ord, &ns.ver, &ns.nState, &ns.vmState, &ns.ip, &ns.replaceRequested); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, ns)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	type poolSync struct {
		id, state      string
		desired        int
		active, ready  int
		anyErr, anyOut bool
	}
	pRows, err := tx.Query(ctx, `SELECT id::text, desired_count, state
		FROM latticeve.k3s_node_pools
		WHERE cluster_id = $1 AND state <> 'deleted'`, clusterID)
	if err != nil {
		return err
	}
	var pools []poolSync
	poolByID := make(map[string]*poolSync)
	for pRows.Next() {
		var ps poolSync
		if err := pRows.Scan(&ps.id, &ps.desired, &ps.state); err != nil {
			pRows.Close()
			return err
		}
		pools = append(pools, ps)
	}
	if err := pRows.Err(); err != nil {
		pRows.Close()
		return err
	}
	pRows.Close()
	for i := range pools {
		poolByID[pools[i].id] = &pools[i]
	}

	var apiCandidates []k3sAPIEndpointCandidate
	var anyError, anyOutdated, anyOutdatedServer bool
	activeCount, readyMatchingCount := 0, 0
	for _, ns := range nodes {
		target := ns.nState
		nodeErr := false
		nodeOut := false
		nodeReadyMatch := false
		switch ns.vmState {
		case "deleted":
			target = "deleted"
		case "error":
			if target != "deleting" && state != "deleting" {
				target = "error"
				if !ns.replaceRequested {
					anyError = true
					nodeErr = true
				}
			}
		case "running":
			if target != "deleting" {
				target = "ready"
				if ns.replaceRequested {
					anyOutdated = true
					nodeOut = true
				} else if ns.ver == clusterVersion {
					readyMatchingCount++
					nodeReadyMatch = true
				} else if ns.ver != "" {
					anyOutdated = true
					nodeOut = true
				}
			}
		case "queued", "provisioning", "stopped":
			if target != "deleting" {
				target = "provisioning"
				if ns.replaceRequested || (ns.ver != "" && ns.ver != clusterVersion) {
					anyOutdated = true
					nodeOut = true
				}
			}
		}
		if target != "deleted" {
			activeCount++
		}
		if ps, ok := poolByID[ns.poolID]; ok {
			if target != "deleted" {
				ps.active++
			}
			if nodeReadyMatch {
				ps.ready++
			}
			if nodeErr {
				ps.anyErr = true
			}
			if nodeOut {
				ps.anyOut = true
			}
		}
		if ns.role == "server" && target != "deleted" && target != "deleting" && (ns.replaceRequested || (ns.ver != "" && ns.ver != clusterVersion)) {
			anyOutdatedServer = true
		}
		if ns.role == "server" && target == "ready" && ns.ip != "" {
			candVer := ns.ver
			if ns.replaceRequested {
				candVer = ""
			}
			apiCandidates = append(apiCandidates, k3sAPIEndpointCandidate{
				IP:      ns.ip,
				Version: candVer,
				VMState: ns.vmState,
				Ordinal: ns.ord,
			})
		}
		if target != ns.nState {
			if target == "deleted" {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = $2, port_id = NULL, updated_at = clock_timestamp() WHERE id = $1`, ns.id, target); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = $2, updated_at = clock_timestamp() WHERE id = $1`, ns.id, target); err != nil {
					return err
				}
			}
		}
	}

	poolDesiredTotal := 0
	allPoolsReady := true
	for i := range pools {
		ps := &pools[i]
		nextPoolState := ps.state
		switch {
		case ps.state == "deleting":
			if ps.active == 0 {
				nextPoolState = "deleted"
			}
		case ps.anyErr:
			nextPoolState = "error"
		case ps.ready == ps.desired && ps.active == ps.desired && !ps.anyOut:
			nextPoolState = "ready"
		default:
			nextPoolState = "reconciling"
		}
		if nextPoolState != ps.state {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_node_pools SET state = $2, updated_at = clock_timestamp() WHERE id = $1::uuid`, ps.id, nextPoolState); err != nil {
				return err
			}
		}
		if nextPoolState != "deleted" && nextPoolState != "deleting" {
			poolDesiredTotal += ps.desired
			if nextPoolState != "ready" {
				allPoolsReady = false
			}
		}
	}

	if state == "deleting" {
		if activeCount == 0 {
			if err := deleteK3sClusterSecurityGroupTx(ctx, tx, projectID, clusterID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
				SET state = 'deleted', observed_generation = $2, updated_at = clock_timestamp() WHERE id = $1`, clusterID, desiredGen); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}

	apiEndpoint := selectK3sAPIEndpoint(apiCandidates, clusterVersion, currentEndpoint, anyOutdatedServer)
	updatedKubeconfig := storedKubeconfig
	if apiEndpoint != "" && kubeconfigYAML != "" {
		rewritten := rewriteKubeconfigServer(kubeconfigYAML, apiEndpoint)
		if rewritten != kubeconfigYAML {
			updatedKubeconfig, err = c.encryptK3sText(ctx, rewritten)
			if err != nil {
				return err
			}
		}
	}

	if anyError {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
			SET state = 'error', updated_at = clock_timestamp()
			WHERE id = $1`, clusterID); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	wantNodes := cpCount + wCount + poolDesiredTotal
	if readyMatchingCount == wantNodes && activeCount == wantNodes && !anyOutdated && allPoolsReady {
		nextReadyState := "ready"
		if state == "degraded" {
			nextReadyState = "degraded"
		}
		if state != nextReadyState || apiEndpoint != currentEndpoint || updatedKubeconfig != storedKubeconfig || observedGen != desiredGen {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
				SET state = $5, api_endpoint = $2, kubeconfig_yaml = CASE WHEN $4 <> '' THEN $4 ELSE kubeconfig_yaml END,
					observed_generation = $3,
					last_error = CASE WHEN $5 = 'ready' THEN '' ELSE last_error END,
					updated_at = clock_timestamp()
				WHERE id = $1`, clusterID, apiEndpoint, desiredGen, updatedKubeconfig, nextReadyState); err != nil {
				return err
			}
		}
	} else {
		nextClusterState := state
		if anyOutdated && state == "ready" {
			nextClusterState = "upgrading"
		}
		nextEndpoint := currentEndpoint
		if apiEndpoint != "" {
			nextEndpoint = apiEndpoint
		}
		if state != nextClusterState || nextEndpoint != currentEndpoint || updatedKubeconfig != storedKubeconfig {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
				SET state = $2, api_endpoint = CASE WHEN $3 <> '' THEN $3 ELSE api_endpoint END,
					kubeconfig_yaml = CASE WHEN $4 <> '' THEN $4 ELSE kubeconfig_yaml END,
					updated_at = clock_timestamp()
				WHERE id = $1`, clusterID, nextClusterState, apiEndpoint, updatedKubeconfig); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

type k3sAPIEndpointCandidate struct {
	IP      string
	Version string
	VMState string
	Ordinal int
}

// selectK3sAPIEndpoint picks a running API server, keeping currentEndpoint pinned
// while outdated servers are still active during a rolling upgrade, and otherwise
// preferring the cluster's target k3s version and the lowest ordinal.
func selectK3sAPIEndpoint(candidates []k3sAPIEndpointCandidate, clusterVersion, currentEndpoint string, keepCurrent bool) string {
	if keepCurrent && currentEndpoint != "" {
		for _, candidate := range candidates {
			if candidate.IP != "" && candidate.VMState == "running" && "https://"+candidate.IP+":6443" == currentEndpoint {
				return currentEndpoint
			}
		}
	}
	bestScore := -1
	bestOrdinal := int(^uint(0) >> 1)
	endpoint := ""
	for _, candidate := range candidates {
		if candidate.IP == "" || candidate.VMState != "running" {
			continue
		}
		score := 1
		if candidate.Version == clusterVersion {
			score += 2
		}
		if score > bestScore || (score == bestScore && candidate.Ordinal < bestOrdinal) {
			bestScore = score
			bestOrdinal = candidate.Ordinal
			endpoint = "https://" + candidate.IP + ":6443"
		}
	}
	return endpoint
}

func rewriteKubeconfigServer(kubeconfigYAML, apiEndpoint string) string {
	lines := strings.Split(kubeconfigYAML, "\n")
	for i, line := range lines {
		indentLen := len(line) - len(strings.TrimLeft(line, " \t"))
		indent := line[:indentLen]
		trimmed := strings.TrimSpace(line)
		listPrefix := ""
		rest := trimmed
		if strings.HasPrefix(rest, "- ") {
			listPrefix = "- "
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
		}
		k, v, ok := strings.Cut(rest, ":")
		if !ok || strings.TrimSpace(k) != "server" {
			continue
		}
		val := strings.TrimRight(strings.Trim(strings.TrimSpace(v), `"'`), "/")
		if strings.HasPrefix(val, "https://") {
			lines[i] = indent + listPrefix + "server: " + apiEndpoint
		}
	}
	return strings.Join(lines, "\n")
}

func (c *Catalog) RecordK3sKubeconfig(ctx context.Context, clusterID, callbackToken, kubeconfigYAML string) error {
	if !catalog.ValidUUID(clusterID) || strings.TrimSpace(callbackToken) == "" ||
		strings.TrimSpace(kubeconfigYAML) == "" || !utf8.ValidString(kubeconfigYAML) || len(kubeconfigYAML) > 256<<10 {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var tokenHash []byte
	var apiEndpoint, existing string
	err = tx.QueryRow(ctx, `SELECT callback_token_hash, api_endpoint, kubeconfig_yaml
		FROM latticeve.k3s_clusters WHERE id = $1 AND state <> 'deleted' FOR UPDATE`, clusterID).
		Scan(&tokenHash, &apiEndpoint, &existing)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(callbackToken))
	if len(tokenHash) != sha256.Size || subtle.ConstantTimeCompare(sum[:], tokenHash) != 1 {
		return catalog.ErrForbidden
	}
	if existing != "" {
		return tx.Commit(ctx)
	}
	serverRows, err := tx.Query(ctx, `SELECT host(node_ip) FROM latticeve.k3s_nodes
		WHERE cluster_id = $1 AND role = 'server' AND state NOT IN ('deleted', 'deleting') AND node_ip IS NOT NULL
		ORDER BY ordinal`, clusterID)
	if err != nil {
		return err
	}
	var serverIPs []string
	for serverRows.Next() {
		var ip string
		if err := serverRows.Scan(&ip); err != nil {
			serverRows.Close()
			return err
		}
		serverIPs = append(serverIPs, ip)
	}
	if err := serverRows.Err(); err != nil {
		serverRows.Close()
		return err
	}
	serverRows.Close()
	if len(serverIPs) == 0 {
		return catalog.ErrInvalidSpecification
	}
	normalizedServer, err := k3s.ValidateKubeconfigForCluster(kubeconfigYAML, serverIPs)
	if err != nil {
		return catalog.ErrInvalidSpecification
	}
	serverURL, _, _, err := k3s.ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return catalog.ErrInvalidSpecification
	}
	normalized := kubeconfigYAML
	if normalizedServer != serverURL {
		normalized = rewriteKubeconfigServer(normalized, normalizedServer)
		parsedAfter, _, _, reparseErr := k3s.ParseKubeconfigClient(normalized)
		if reparseErr != nil || parsedAfter != normalizedServer {
			return catalog.ErrInvalidSpecification
		}
	}
	storedNormalized, err := c.encryptK3sText(ctx, normalized)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET kubeconfig_yaml = $2, kubeconfig_received_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1`, clusterID, storedNormalized); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) GetK3sKubeconfig(ctx context.Context, projectID, clusterID string) (string, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return "", catalog.ErrInvalidSpecification
	}
	var kubeconfig string
	err := c.pool.QueryRow(ctx, `SELECT kubeconfig_yaml FROM latticeve.k3s_clusters
		WHERE project_id = $1 AND id = $2 AND state <> 'deleted'`, projectID, clusterID).Scan(&kubeconfig)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if kubeconfig == "" {
		return "", catalog.ErrInvalidState
	}
	return c.decryptK3sText(ctx, kubeconfig)
}

func (c *Catalog) ListK3sClustersForAutoscaling(ctx context.Context) ([]k3s.AutoscaleClusterState, error) {
	rows, err := c.pool.Query(ctx, `SELECT c.id::text, c.project_id::text, c.name, c.state, c.desired_generation, c.observed_generation,
			c.worker_count, c.autoscale_enabled, c.min_workers, c.max_workers,
			c.scale_up_cpu_percent, c.scale_down_cpu_percent, c.cooldown_seconds, c.last_scaled_at, c.kubeconfig_yaml
		FROM latticeve.k3s_clusters c
		WHERE c.autoscale_enabled = true AND c.state = 'ready'
		ORDER BY c.created_at ASC, c.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []k3s.AutoscaleClusterState
	for rows.Next() {
		var item k3s.AutoscaleClusterState
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.State, &item.DesiredGeneration, &item.ObservedGeneration,
			&item.WorkerCount, &item.AutoscaleEnabled, &item.MinWorkers, &item.MaxWorkers,
			&item.ScaleUpCPUPercent, &item.ScaleDownCPUPercent, &item.CooldownSeconds, &item.LastScaledAt, &item.KubeconfigYAML); err != nil {
			return nil, err
		}
		if item.KubeconfigYAML != "" {
			decrypted, err := c.decryptK3sText(ctx, item.KubeconfigYAML)
			if err != nil {
				return nil, err
			}
			item.KubeconfigYAML = decrypted
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		var nonRunning int
		var cpuCount int
		var avgCPU float64
		if err := c.pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE n.node_pool_id IS NULL AND (n.state <> 'ready' OR vm.state <> 'running')),
			count(*) FILTER (WHERE n.node_pool_id IS NULL AND n.role = 'agent' AND vm.state = 'running' AND m.observed_at > now() - interval '2 minutes'),
			coalesce(avg(m.cpu_percent) FILTER (WHERE n.node_pool_id IS NULL AND n.role = 'agent' AND vm.state = 'running' AND m.observed_at > now() - interval '2 minutes'), 0)
			FROM latticeve.k3s_nodes n
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
			LEFT JOIN latticeve.vm_metrics m ON m.vm_id = vm.id
			WHERE n.cluster_id = $1::uuid AND n.state <> 'deleted'`, out[i].ID).
			Scan(&nonRunning, &cpuCount, &avgCPU); err != nil {
			return nil, err
		}
		out[i].AllNodesRunning = nonRunning == 0
		out[i].HasWorkerMetrics = cpuCount > 0
		out[i].AvgWorkerCPUPercent = avgCPU
	}
	return out, nil
}

func (c *Catalog) ApplyK3sAutoscaleDecision(ctx context.Context, clusterID string, newWorkerCount int, reason string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID string
	err = tx.QueryRow(ctx, `SELECT project_id::text FROM latticeve.k3s_clusters WHERE id = $1::uuid`, clusterID).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
	if err != nil {
		return err
	}

	var name, state, workerOfferingID string
	var workerCount, minWorkers, maxWorkers int
	var autoscaleEnabled bool
	err = tx.QueryRow(ctx, `SELECT project_id::text, name, state, autoscale_enabled, worker_count, min_workers, max_workers, worker_offering_id::text
		FROM latticeve.k3s_clusters WHERE id = $1::uuid FOR UPDATE`, clusterID).
		Scan(&projectID, &name, &state, &autoscaleEnabled, &workerCount, &minWorkers, &maxWorkers, &workerOfferingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if state != "ready" || !autoscaleEnabled || newWorkerCount < minWorkers || newWorkerCount > maxWorkers || newWorkerCount == workerCount {
		return nil
	}
	if newWorkerCount > workerCount {
		var cpus int
		var mem, disk int64
		if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1`, workerOfferingID).
			Scan(&cpus, &mem, &disk); err != nil {
			return err
		}
		nodes := int64(newWorkerCount - workerCount)
		if quotaState.exceeds(nodes, nodes*int64(cpus), nodes*mem, nodes*disk) {
			return catalog.ErrQuotaExceeded
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET worker_count = $2, state = 'reconciling', desired_generation = desired_generation + 1,
			last_scaled_at = clock_timestamp(), last_scale_reason = $3, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'ready' AND autoscale_enabled = true`,
		clusterID, newWorkerCount, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "k3s-autoscaler",
		Category:     "k3s",
		Action:       "k3s.autoscale",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s worker_count=%d (%s)", name, newWorkerCount, reason),
	})
	return nil
}

func (c *Catalog) ListK3sClustersForAutoUpgrade(ctx context.Context) ([]k3s.AutoUpgradeClusterState, error) {
	rows, err := c.pool.Query(ctx, `SELECT c.id::text, c.project_id::text, c.name, c.state, c.k3s_version, c.upgrade_channel,
			c.desired_generation, c.observed_generation, c.auto_upgrade_enabled
		FROM latticeve.k3s_clusters c
		WHERE c.auto_upgrade_enabled = true AND c.state = 'ready'
		ORDER BY c.created_at ASC, c.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []k3s.AutoUpgradeClusterState
	for rows.Next() {
		var item k3s.AutoUpgradeClusterState
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.State, &item.K3sVersion, &item.UpgradeChannel,
			&item.DesiredGeneration, &item.ObservedGeneration, &item.AutoUpgradeEnabled); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		var nonRunning int
		if err := c.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE n.state <> 'ready' OR vm.state <> 'running')
			FROM latticeve.k3s_nodes n
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
			WHERE n.cluster_id = $1::uuid AND n.state <> 'deleted'`, out[i].ID).Scan(&nonRunning); err != nil {
			return nil, err
		}
		out[i].AllNodesRunning = nonRunning == 0
	}
	return out, nil
}

func (c *Catalog) ApplyK3sAutoUpgrade(ctx context.Context, clusterID, expectedVersion, targetVersion, reason string) error {
	if err := k3s.ValidateK3sUpgrade(expectedVersion, targetVersion); err != nil {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, name, state, currentVersion, runtime, architecture string
	var autoEnabled bool
	err = tx.QueryRow(ctx, `SELECT project_id::text, name, state, k3s_version, auto_upgrade_enabled, runtime, architecture
		FROM latticeve.k3s_clusters WHERE id = $1::uuid FOR UPDATE`, clusterID).
		Scan(&projectID, &name, &state, &currentVersion, &autoEnabled, &runtime, &architecture)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if state != "ready" || !autoEnabled || currentVersion != expectedVersion {
		return nil
	}

	targetTemplate, err := resolveK3sUpgradeTemplateTx(ctx, tx, projectID, clusterID, targetVersion, "")
	if err != nil {
		if errors.Is(err, catalog.ErrK3sImageUnavailable) ||
			errors.Is(err, catalog.ErrOfferingUnavailable) ||
			errors.Is(err, catalog.ErrNotFound) ||
			errors.Is(err, catalog.ErrTemplateVersionMismatch) {
			// No compatible published image yet; retry on a later reconcile.
			return nil
		}
		return err
	}
	if err := advanceK3sNodePoolsForUpgradeTx(ctx, tx, projectID, clusterID, targetVersion, runtime, architecture, targetTemplate.ID); err != nil {
		if errors.Is(err, catalog.ErrK3sImageUnavailable) ||
			errors.Is(err, catalog.ErrOfferingUnavailable) ||
			errors.Is(err, catalog.ErrNotFound) ||
			errors.Is(err, catalog.ErrTemplateVersionMismatch) {
			return nil
		}
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET k3s_version = $2, template_id = $4, state = 'upgrading', desired_generation = desired_generation + 1,
			last_upgraded_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'ready' AND auto_upgrade_enabled = true AND k3s_version = $3`,
		clusterID, targetVersion, expectedVersion, targetTemplate.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "k3s-auto-upgrade",
		Category:     "k3s",
		Action:       "k3s.auto_upgrade",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s %s", name, reason),
	})
	return nil
}

func (c *Catalog) ListK3sClustersForHealthCheck(ctx context.Context) ([]k3s.HealthClusterState, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, state, auto_heal_enabled, control_plane_count, last_healed_at, coalesce(kubeconfig_yaml, '')
		FROM latticeve.k3s_clusters
		WHERE state IN ('ready', 'degraded') AND api_endpoint <> '' AND coalesce(kubeconfig_yaml, '') <> ''
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]k3s.HealthClusterState, 0)
	byID := make(map[string]int)
	for rows.Next() {
		var item k3s.HealthClusterState
		if err := rows.Scan(&item.ID, &item.Name, &item.State, &item.AutoHealEnabled, &item.ControlPlaneCount, &item.LastHealedAt, &item.KubeconfigYAML); err != nil {
			return nil, err
		}
		if item.KubeconfigYAML != "" {
			decrypted, err := c.decryptK3sText(ctx, item.KubeconfigYAML)
			if err != nil {
				return nil, err
			}
			item.KubeconfigYAML = decrypted
		}
		byID[item.ID] = len(out)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(out))
	for _, cItem := range out {
		ids = append(ids, cItem.ID)
	}
	nRows, err := c.pool.Query(ctx, `SELECT n.cluster_id::text, n.id::text, n.role, n.ordinal,
			coalesce(vm.name, ''), coalesce(host(n.node_ip), ''), n.state, coalesce(vm.state, ''), n.replace_requested_at IS NOT NULL, n.created_at
		FROM latticeve.k3s_nodes n
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.cluster_id = ANY($1::uuid[]) AND n.state NOT IN ('deleted', 'deleting')
		ORDER BY n.cluster_id, n.role DESC, n.ordinal ASC`, ids)
	if err != nil {
		return nil, err
	}
	defer nRows.Close()
	for nRows.Next() {
		var clusterID string
		var node k3s.HealthNodeState
		if err := nRows.Scan(&clusterID, &node.ID, &node.Role, &node.Ordinal, &node.NodeName, &node.NodeIP, &node.State, &node.VMState, &node.ReplaceRequested, &node.CreatedAt); err != nil {
			return nil, err
		}
		if idx, ok := byID[clusterID]; ok {
			out[idx].Nodes = append(out[idx].Nodes, node)
		}
	}
	if err := nRows.Err(); err != nil {
		return nil, err
	}

	dRows, err := c.pool.Query(ctx, `SELECT n.cluster_id::text, coalesce(vm.name, '')
		FROM latticeve.k3s_nodes n
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.cluster_id = ANY($1::uuid[]) AND n.state = 'deleted'
			AND coalesce(vm.state, 'deleted') = 'deleted' AND coalesce(vm.name, '') <> ''`, ids)
	if err != nil {
		return nil, err
	}
	defer dRows.Close()
	for dRows.Next() {
		var clusterID, nodeName string
		if err := dRows.Scan(&clusterID, &nodeName); err != nil {
			return nil, err
		}
		if idx, ok := byID[clusterID]; ok {
			out[idx].DeletedNodeNames = append(out[idx].DeletedNodeNames, nodeName)
		}
	}
	return out, dRows.Err()
}

func (c *Catalog) ReportK3sClusterHealth(ctx context.Context, clusterID string, healthy bool, reason string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var name, state string
	err = tx.QueryRow(ctx, `SELECT name, state FROM latticeve.k3s_clusters WHERE id = $1::uuid FOR UPDATE`, clusterID).Scan(&name, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	var emitted *catalog.Alert
	if !healthy {
		if state != "ready" && state != "degraded" {
			return tx.Commit(ctx)
		}
		msg := strings.TrimSpace(reason)
		if msg == "" {
			msg = "Kubernetes API server /readyz check failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
			SET state = 'degraded', last_error = $2, updated_at = clock_timestamp()
			WHERE id = $1::uuid`, clusterID, msg); err != nil {
			return err
		}
		var hasOpen bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM latticeve.alerts
				WHERE category = 'k3s' AND resource_type = 'k3s_cluster' AND resource_id = $1 AND state = 'open'
			)`, clusterID).Scan(&hasOpen); err != nil {
			return err
		}
		if !hasOpen {
			alertID, idErr := newUUID()
			if idErr != nil {
				return idErr
			}
			var alert catalog.Alert
			if err := tx.QueryRow(ctx, `INSERT INTO latticeve.alerts
				(id, severity, category, title, message, resource_type, resource_id, state)
				VALUES ($1, 'critical', 'k3s', $2, $3, 'k3s_cluster', $4, 'open')
				RETURNING id::text, COALESCE(zone_id::text, ''), severity, category, title, message, resource_type, resource_id, state,
					acknowledged_by, created_at, updated_at`,
				alertID, fmt.Sprintf("Kubernetes cluster %s is degraded", name), msg, clusterID).
				Scan(&alert.ID, &alert.ZoneID, &alert.Severity, &alert.Category, &alert.Title, &alert.Message,
					&alert.ResourceType, &alert.ResourceID, &alert.State, &alert.AcknowledgedBy,
					&alert.CreatedAt, &alert.UpdatedAt); err != nil {
				return err
			}
			emitted = &alert
		} else {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.alerts
				SET message = $2, updated_at = clock_timestamp()
				WHERE category = 'k3s' AND resource_type = 'k3s_cluster' AND resource_id = $1 AND state = 'open' AND message <> $2`,
				clusterID, msg); err != nil {
				return err
			}
		}
	} else {
		if state == "degraded" {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
				SET state = 'ready', last_error = '', updated_at = clock_timestamp()
				WHERE id = $1::uuid`, clusterID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.alerts
			SET state = 'resolved', acknowledged_by = 'k3s-health-probe', updated_at = clock_timestamp()
			WHERE category = 'k3s' AND resource_type = 'k3s_cluster' AND resource_id = $1 AND state = 'open'`, clusterID); err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if emitted != nil && c.onAlert != nil {
		c.onAlert(*emitted)
	}
	return nil
}

func sanitizeK3sNodeHealthState(state string) string {
	switch strings.TrimSpace(state) {
	case "ready", "not_ready", "not_joined", "unreachable", "unhealthy", "unknown":
		return strings.TrimSpace(state)
	default:
		return "unknown"
	}
}

func sanitizeK3sNodeHealthReason(reason string) string {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return ""
	}
	if !utf8.ValidString(trimmed) {
		trimmed = strings.ToValidUTF8(trimmed, "")
	}
	trimmed = strings.ReplaceAll(trimmed, "\x00", "")
	trimmed = strings.TrimSpace(trimmed)
	if runes := []rune(trimmed); len(runes) > 256 {
		return string(runes[:256])
	}
	return trimmed
}

func (c *Catalog) ReportK3sNodeHealth(ctx context.Context, clusterID string, updates []k3s.NodeHealthUpdate) error {
	if !catalog.ValidUUID(clusterID) || len(updates) == 0 {
		return nil
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	for _, u := range updates {
		if !catalog.ValidUUID(u.NodeID) {
			continue
		}
		state := sanitizeK3sNodeHealthState(u.HealthState)
		reason := sanitizeK3sNodeHealthReason(u.HealthReason)
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes
			SET health_state = $3,
				health_reason = $4,
				health_checked_at = clock_timestamp(),
				updated_at = CASE
					WHEN health_state IS DISTINCT FROM $3 OR health_reason IS DISTINCT FROM $4
					THEN clock_timestamp()
					ELSE updated_at
				END
			WHERE id = $1::uuid AND cluster_id = $2::uuid AND state <> 'deleted'`,
			u.NodeID, clusterID, state, reason); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func sanitizeK3sReplaceReason(reason string) string {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return "operator requested replacement"
	}
	if !utf8.ValidString(trimmed) {
		trimmed = strings.ToValidUTF8(trimmed, "")
	}
	trimmed = strings.ReplaceAll(trimmed, "\x00", "")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "operator requested replacement"
	}
	if runes := []rune(trimmed); len(runes) > 256 {
		return string(runes[:256])
	}
	return trimmed
}

func (c *Catalog) ReplaceK3sNode(ctx context.Context, actor catalog.Principal, projectID, clusterID, nodeID, reason string) (catalog.K3sNode, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(nodeID) {
		return catalog.K3sNode{}, fmt.Errorf("%w: project_id, cluster_id, and node_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	cleanReason := sanitizeK3sReplaceReason(reason)

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sNode{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sNode{}, err
	}

	var clusterName, clusterState string
	err = tx.QueryRow(ctx, `SELECT name, state FROM latticeve.k3s_clusters
		WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, clusterID, projectID).
		Scan(&clusterName, &clusterState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNode{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNode{}, err
	}
	if clusterState == "deleting" || clusterState == "deleted" || clusterState == "upgrading" {
		return catalog.K3sNode{}, fmt.Errorf("%w: cannot replace a node while cluster is in state %q", catalog.ErrInvalidState, clusterState)
	}

	var n catalog.K3sNode
	var nodeVMID *string
	err = tx.QueryRow(ctx, `SELECT id::text, cluster_id::text, project_id::text, role, ordinal,
			coalesce(vm_id::text, ''), coalesce(port_id::text, ''), coalesce(host(node_ip), ''),
			k3s_version, state, health_state, health_reason, health_checked_at,
			replace_requested_at, replace_reason, created_at, updated_at
		FROM latticeve.k3s_nodes
		WHERE id = $1::uuid AND cluster_id = $2::uuid AND project_id = $3::uuid FOR UPDATE`,
		nodeID, clusterID, projectID).
		Scan(&n.ID, &n.ClusterID, &n.ProjectID, &n.Role, &n.Ordinal, &n.VMID, &n.PortID,
			&n.NodeIP, &n.K3sVersion, &n.State, &n.HealthState, &n.HealthReason, &n.HealthCheckedAt,
			&n.ReplaceRequestedAt, &n.ReplaceReason, &n.CreatedAt, &n.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNode{}, fmt.Errorf("%w: k3s node not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNode{}, err
	}
	if n.State == "deleting" || n.State == "deleted" {
		return catalog.K3sNode{}, fmt.Errorf("%w: cannot replace node in state %q", catalog.ErrInvalidState, n.State)
	}
	if n.ReplaceRequestedAt != nil {
		return catalog.K3sNode{}, fmt.Errorf("%w: replacement is already requested for this node", catalog.ErrConflict)
	}
	if n.VMID != "" {
		v := n.VMID
		nodeVMID = &v
	}

	err = tx.QueryRow(ctx, `UPDATE latticeve.k3s_nodes
		SET replace_requested_at = clock_timestamp(), replace_reason = $2, updated_at = clock_timestamp()
		WHERE id = $1::uuid
		RETURNING replace_requested_at, replace_reason, updated_at`, nodeID, cleanReason).
		Scan(&n.ReplaceRequestedAt, &n.ReplaceReason, &n.UpdatedAt)
	if err != nil {
		return catalog.K3sNode{}, err
	}
	if nodeVMID != nil {
		_ = tx.QueryRow(ctx, `SELECT coalesce(name, ''), coalesce(state, '') FROM latticeve.virtual_machines WHERE id = $1::uuid`, *nodeVMID).
			Scan(&n.NodeName, &n.VMState)
	}

	nextState := clusterState
	if clusterState == "ready" || clusterState == "degraded" || clusterState == "error" {
		nextState = "reconciling"
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = $2, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID, nextState); err != nil {
		return catalog.K3sNode{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sNode{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "k3s",
		Action:       "k3s.node_replace",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s replacing %s node %s (%s)", clusterName, n.Role, n.ID, cleanReason),
	})
	return n, nil
}

func (c *Catalog) TriggerK3sNodeAutoHeal(ctx context.Context, clusterID, nodeID, reason string) error {
	if !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(nodeID) {
		return catalog.ErrInvalidSpecification
	}
	cleanReason := "auto-heal: " + sanitizeK3sReplaceReason(reason)
	if runes := []rune(cleanReason); len(runes) > 256 {
		cleanReason = string(runes[:256])
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, clusterName, clusterState string
	var autoHealEnabled bool
	err = tx.QueryRow(ctx, `SELECT project_id::text, name, state, auto_heal_enabled
		FROM latticeve.k3s_clusters WHERE id = $1::uuid FOR UPDATE`, clusterID).
		Scan(&projectID, &clusterName, &clusterState, &autoHealEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !autoHealEnabled || (clusterState != "ready" && clusterState != "degraded") {
		return nil
	}

	var inFlight bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.k3s_nodes
			WHERE cluster_id = $1::uuid AND state <> 'deleted' AND (state = 'deleting' OR replace_requested_at IS NOT NULL)
		)`, clusterID).Scan(&inFlight); err != nil {
		return err
	}
	if inFlight {
		return nil
	}

	var nodeRole, nodeState string
	err = tx.QueryRow(ctx, `SELECT role, state FROM latticeve.k3s_nodes
		WHERE id = $1::uuid AND cluster_id = $2::uuid AND state NOT IN ('deleted', 'deleting') AND replace_requested_at IS NULL
		FOR UPDATE`, nodeID, clusterID).Scan(&nodeRole, &nodeState)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes
		SET replace_requested_at = clock_timestamp(), replace_reason = $2, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, nodeID, cleanReason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = 'reconciling', last_healed_at = clock_timestamp(), desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "k3s-auto-heal",
		Category:     "k3s",
		Action:       "k3s.node_auto_heal",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "warning",
		Message:      fmt.Sprintf("%s auto-healing %s node %s (%s)", clusterName, nodeRole, nodeID, cleanReason),
	})
	return nil
}

// CancelK3sNodeReplace clears a pending replacement request when the
// controller cannot safely provision a replacement surge (for example quota
// exhaustion on a sole control-plane node).
func (c *Catalog) CancelK3sNodeReplace(ctx context.Context, clusterID, nodeID, reason string) error {
	if !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(nodeID) {
		return catalog.ErrInvalidSpecification
	}
	cleanReason := sanitizeK3sReplaceReason(reason)

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, clusterName, clusterState string
	err = tx.QueryRow(ctx, `SELECT project_id::text, name, state FROM latticeve.k3s_clusters
		WHERE id = $1::uuid FOR UPDATE`, clusterID).Scan(&projectID, &clusterName, &clusterState)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var nodeRole string
	err = tx.QueryRow(ctx, `SELECT role FROM latticeve.k3s_nodes
		WHERE id = $1::uuid AND cluster_id = $2::uuid FOR UPDATE`, nodeID, clusterID).Scan(&nodeRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes
		SET replace_requested_at = NULL, replace_reason = '', updated_at = clock_timestamp()
		WHERE id = $1::uuid AND cluster_id = $2::uuid AND replace_requested_at IS NOT NULL`, nodeID, clusterID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx)
	}
	nextState := clusterState
	if nextState == "reconciling" {
		nextState = "degraded"
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = $2, last_error = $3, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID, nextState, cleanReason); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "k3s-controller",
		Category:     "k3s",
		Action:       "k3s.node_replace_cancelled",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "warning",
		Message:      fmt.Sprintf("%s cancelled replacement of %s node %s (%s)", clusterName, nodeRole, nodeID, cleanReason),
	})
	return nil
}
