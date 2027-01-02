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
	"math"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/networking"
)

type Catalog struct {
	pool              *pgxpool.Pool
	publicURL         string
	controllerCAPEM   string
	deletedVisibility time.Duration
	failoverDelay     time.Duration
	unreachableAfter  time.Duration
	vmReconcileGrace   time.Duration
	onAlert            func(catalog.Alert)
	cache              cache.Store
	onTaskQueued       func(hostID string)
	vmMetricsFlushMu   sync.Mutex
	vmMetricsLastFlush map[string]time.Time
	heartbeatCacheMu   sync.Mutex
	pciHeartbeatSync   map[string]pciHeartbeatSyncState
	certHeartbeatFP    map[string][sha256.Size]byte
}

func NewCatalog(pool *pgxpool.Pool) *Catalog {
	return &Catalog{
		pool:              pool,
		deletedVisibility: time.Hour,
		failoverDelay:     5 * time.Minute,
		unreachableAfter:  3 * time.Minute,
		vmReconcileGrace:  20 * time.Second,
	}
}

func (c *Catalog) SetPublicURL(url string) {
	c.publicURL = strings.TrimRight(strings.TrimSpace(url), "/")
}

func (c *Catalog) SetControllerCAPEM(pem string) {
	c.controllerCAPEM = strings.TrimSpace(pem)
}

func (c *Catalog) SetDeletedVisibility(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.deletedVisibility = d
}

func (c *Catalog) SetFailoverDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.failoverDelay = d
}

func (c *Catalog) SetHostUnreachableAfter(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.unreachableAfter = d
}

func (c *Catalog) FailoverDelay() time.Duration {
	if c == nil {
		return 5 * time.Minute
	}
	if c.unreachableAfter > c.failoverDelay {
		return c.unreachableAfter
	}
	return c.failoverDelay
}

func (c *Catalog) SetOnAlert(fn func(catalog.Alert)) {
	c.onAlert = fn
}

func (c *Catalog) HasOnAlert() bool {
	return c != nil && c.onAlert != nil
}

func (c *Catalog) deletedVisibilityWindow() time.Duration {
	if c == nil {
		return time.Hour
	}
	return c.deletedVisibility
}

func ValidateHostAgentCA(ctx context.Context, pool *pgxpool.Pool, fingerprint []byte) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var clusterID string
	var pinned []byte
	err = tx.QueryRow(ctx, `SELECT cluster_id::text,host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton=true FOR UPDATE`).Scan(&clusterID, &pinned)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("installation identity is missing")
	}
	if err != nil {
		return err
	}
	if len(fingerprint) == 0 {
		if len(pinned) != 0 {
			return errors.New("the configured host-agent CA is required by this installation")
		}
		return tx.Commit(ctx)
	}
	if len(fingerprint) != sha256.Size {
		return errors.New("invalid host-agent CA fingerprint")
	}
	if len(pinned) == 0 {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.installation_identity SET host_agent_ca_fingerprint=$1 WHERE singleton=true`, fingerprint); err != nil {
			return err
		}
	} else if subtle.ConstantTimeCompare(pinned, fingerprint) != 1 {
		return errors.New("configured host-agent CA does not match the CA pinned to this installation")
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ClusterID(ctx context.Context) (string, error) {
	var id string
	err := c.pool.QueryRow(ctx, `SELECT cluster_id::text FROM latticeve.installation_identity WHERE singleton=true`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("installation identity is missing")
	}
	return id, err
}

func (c *Catalog) MarkStaleHostsUnreachable(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan < time.Second || olderThan > 24*time.Hour {
		return 0, catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.hosts SET state='unreachable',updated_at=clock_timestamp()
		WHERE state='enabled' AND last_heartbeat_at IS NOT NULL AND last_heartbeat_at < clock_timestamp() - ($1::double precision * interval '1 microsecond')`, olderThan.Microseconds())
	if err != nil {
		return 0, err
	}
	failoverAfter := olderThan
	if c.failoverDelay > failoverAfter {
		failoverAfter = c.failoverDelay
	}
	if err := c.failoverUnreachableHostVMs(ctx, failoverAfter); err != nil {
		return tag.RowsAffected(), err
	}
	return tag.RowsAffected(), nil
}

func (c *Catalog) failoverUnreachableHostVMs(ctx context.Context, failoverAfter time.Duration) error {
	rows, err := c.pool.Query(ctx, `SELECT vm.id::text, vm.project_id::text, h.zone_id::text, h.id::text, vm.storage_pool_id::text
		FROM latticeve.virtual_machines vm
		JOIN latticeve.hosts h ON h.id = vm.host_id
		JOIN latticeve.storage_pools sp ON sp.id = vm.storage_pool_id
		WHERE vm.state = 'running'
			AND h.state = 'unreachable'
			AND (h.last_heartbeat_at IS NULL OR h.last_heartbeat_at < clock_timestamp() - ($1::double precision * interval '1 microsecond'))
			AND sp.shared = true
			AND sp.state = 'enabled'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.jobs j
				WHERE j.project_id = vm.project_id AND j.resource_id = vm.id AND j.status IN ('queued', 'running')
			)
		ORDER BY vm.created_at, vm.id`, failoverAfter.Microseconds())
	if err != nil {
		return err
	}
	type candidate struct {
		vmID, projectID, zoneID, oldHostID, poolID string
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.vmID, &item.projectID, &item.zoneID, &item.oldHostID, &item.poolID); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, item := range candidates {
		if err := c.failoverSingleVM(ctx, item.vmID, item.projectID, item.zoneID, item.oldHostID, item.poolID); err != nil {
			return err
		}
	}
	return nil
}

func (c *Catalog) failoverSingleVM(ctx context.Context, vmID, projectID, zoneID, oldHostID, poolID string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var state, hostID, hostState, srcArch string
	var desiredGen int64
	err = tx.QueryRow(ctx, `SELECT vm.state, vm.host_id::text, h.state, h.architecture, vm.desired_generation
		FROM latticeve.virtual_machines vm
		JOIN latticeve.hosts h ON h.id = vm.host_id
		WHERE vm.id = $1 AND vm.project_id = $2 FOR UPDATE OF vm`, vmID, projectID).
		Scan(&state, &hostID, &hostState, &srcArch, &desiredGen)
	if errors.Is(err, pgx.ErrNoRows) || state != "running" || hostID != oldHostID || hostState != "unreachable" {
		return nil
	}
	if err != nil {
		return err
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil || active {
		return err
	}
	var targetHost string
	err = tx.QueryRow(ctx, `SELECT h.id::text
		FROM latticeve.hosts h
		JOIN latticeve.host_storage_pools hsp ON hsp.host_id = h.id
		WHERE h.zone_id = $1 AND h.id <> $2 AND h.state = 'enabled' AND h.kvm_available = true
			AND h.last_heartbeat_at IS NOT NULL
			AND ($4 = '' OR h.architecture = $4)
			AND hsp.storage_pool_id = $3 AND hsp.state = 'enabled'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.host_pci_devices pd
				WHERE pd.attached_vm_id = $6
			)
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.volumes v
				WHERE v.project_id = $5 AND v.attached_vm_id = $6 AND v.state IN ('attached', 'attaching', 'detaching', 'resizing')
					AND v.storage_pool_id IS NOT NULL
					AND NOT EXISTS (
						SELECT 1 FROM latticeve.host_storage_pools dhsp
						WHERE dhsp.host_id = h.id AND dhsp.storage_pool_id = v.storage_pool_id AND dhsp.state = 'enabled'
					)
			)
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.affinity_group_members agm
				JOIN latticeve.affinity_groups ag ON ag.id = agm.affinity_group_id
				JOIN latticeve.affinity_group_members peer ON peer.affinity_group_id = ag.id AND peer.vm_id <> $6
				JOIN latticeve.virtual_machines pvm ON pvm.id = peer.vm_id AND pvm.state <> 'deleted'
				WHERE agm.vm_id = $6 AND ag.type = 'host_anti_affinity' AND pvm.host_id = h.id
			)
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.affinity_group_members agm
				JOIN latticeve.affinity_groups ag ON ag.id = agm.affinity_group_id
				JOIN latticeve.affinity_group_members peer ON peer.affinity_group_id = ag.id AND peer.vm_id <> $6
				JOIN latticeve.virtual_machines pvm ON pvm.id = peer.vm_id AND pvm.state <> 'deleted'
				WHERE agm.vm_id = $6 AND ag.type = 'host_affinity' AND pvm.host_id IS NOT NULL AND pvm.host_id <> h.id
			)
		ORDER BY (SELECT count(*) FROM latticeve.virtual_machines vm2 WHERE vm2.host_id = h.id AND vm2.state IN ('running', 'provisioning')), h.id
		LIMIT 1`, zoneID, oldHostID, poolID, srcArch, projectID, vmID).Scan(&targetHost)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	nextGen := desiredGen + 1
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
		SET host_id = $2, state = 'provisioning', desired_generation = $3, updated_at = now()
		WHERE id = $1`, vmID, targetHost, nextGen); err != nil {
		return err
	}
	if err := relocateVMOwnedResourcesTx(ctx, tx, projectID, vmID, targetHost); err != nil {
		return err
	}
	reqJSON, _ := json.Marshal(struct {
		Action         string `json:"action"`
		FailoverFrom   string `json:"failover_from"`
		FailoverTarget string `json:"failover_target"`
	}{"start", oldHostID, targetHost})
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      projectID,
		ResourceID:     vmID,
		Action:         "start",
		IdempotencyKey: fmt.Sprintf("ha-failover:%s:%d", vmID, nextGen),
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
	c.notifyTaskQueued(targetHost)
	return nil
}

func (c *Catalog) ListZones(ctx context.Context) ([]catalog.Zone, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, description, state, created_at
		FROM latticeve.zones ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	zones := make([]catalog.Zone, 0)
	for rows.Next() {
		var zone catalog.Zone
		if err := rows.Scan(&zone.ID, &zone.Name, &zone.Description, &zone.State, &zone.CreatedAt); err != nil {
			return nil, err
		}
		zones = append(zones, zone)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return zones, nil
}

func (c *Catalog) CreateZone(ctx context.Context, name, description string) (catalog.Zone, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Zone{}, err
	}
	var zone catalog.Zone
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.zones (id, name, description)
		VALUES ($1, $2, $3) RETURNING id::text, name, description, state, created_at`,
		id, name, description).Scan(&zone.ID, &zone.Name, &zone.Description, &zone.State, &zone.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.Zone{}, catalog.ErrConflict
		}
		return catalog.Zone{}, err
	}
	return zone, nil
}

func (c *Catalog) UpdateZone(ctx context.Context, zoneID, name, description string) (catalog.Zone, error) {
	if !catalog.ValidUUID(zoneID) {
		return catalog.Zone{}, catalog.ErrNotFound
	}
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	var zone catalog.Zone
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.zones
		SET name = $2, description = $3
		WHERE id = $1::uuid
		RETURNING id::text, name, description, state, created_at`,
		zoneID, name, description).Scan(&zone.ID, &zone.Name, &zone.Description, &zone.State, &zone.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Zone{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Zone{}, mapConflict(err)
	}
	return zone, nil
}

func (c *Catalog) DeleteZone(ctx context.Context, zoneID string) error {
	if !catalog.ValidUUID(zoneID) {
		return catalog.ErrNotFound
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var lockedID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.zones WHERE id = $1::uuid FOR UPDATE`, zoneID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}

	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.hosts WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.storage_pools WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.provider_networks WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.networks WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.vpcs WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.vpc_peerings WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.load_balancers WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.floating_ips WHERE zone_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.volumes WHERE zone_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.volume_snapshots WHERE volume_id IN (
			SELECT id FROM latticeve.volumes WHERE zone_id = $1::uuid
		) AND state <> 'deleted'
	)`, zoneID).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return catalog.ErrConflict
	}

	for _, stmt := range []string{
		`DELETE FROM latticeve.volume_snapshots WHERE volume_id IN (SELECT id FROM latticeve.volumes WHERE zone_id = $1::uuid AND state = 'deleted') AND state = 'deleted'`,
		`DELETE FROM latticeve.volumes WHERE zone_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.zones WHERE id = $1::uuid`,
	} {
		if _, err := tx.Exec(ctx, stmt, zoneID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return catalog.ErrConflict
			}
			return err
		}
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ListHosts(ctx context.Context, zoneID string) ([]catalog.Host, error) {
	if !catalog.ValidUUID(zoneID) {
		return nil, catalog.ErrNotFound
	}
	var zoneExists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id = $1::uuid)`, zoneID).Scan(&zoneExists); err != nil {
		return nil, err
	}
	if !zoneExists {
		return nil, catalog.ErrNotFound
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, zone_id::text, name, host(management_address), state, cpus, memory_bytes, cpu_percent, memory_used_bytes, load_1m, architecture, kvm_available, iommu_enabled, libvirt_version, agent_version, last_heartbeat_at, created_at, updated_at
		FROM latticeve.hosts WHERE zone_id = $1::uuid ORDER BY name, id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := make([]catalog.Host, 0)
	for rows.Next() {
		var host catalog.Host
		if err := rows.Scan(&host.ID, &host.ZoneID, &host.Name, &host.ManagementAddress, &host.State, &host.CPUs, &host.MemoryBytes, &host.CPUPercent, &host.MemoryUsedBytes, &host.Load1m, &host.Architecture, &host.KVMAvailable, &host.IOMMUEnabled, &host.LibvirtVersion, &host.AgentVersion, &host.LastHeartbeatAt, &host.CreatedAt, &host.UpdatedAt); err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}

func isValidHostName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func (c *Catalog) CreateHost(ctx context.Context, spec catalog.HostSpec) (catalog.Host, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ZoneID) || !isValidHostName(spec.Name) {
		return catalog.Host{}, errors.New("invalid host specification")
	}
	address, err := netip.ParseAddr(spec.ManagementAddress)
	if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
		return catalog.Host{}, errors.New("management address must be a unicast IP address")
	}
	id, err := newUUID()
	if err != nil {
		return catalog.Host{}, err
	}
	var host catalog.Host
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, cpus, memory_bytes)
		SELECT $1, z.id, $3, $4::inet, 0, 0 FROM latticeve.zones z WHERE z.id = $2::uuid AND z.state = 'enabled'
		RETURNING id::text, zone_id::text, name, host(management_address), state, cpus, memory_bytes, cpu_percent, memory_used_bytes, load_1m, architecture, kvm_available, iommu_enabled, libvirt_version, agent_version, last_heartbeat_at, created_at, updated_at`,
		id, spec.ZoneID, spec.Name, address.String()).
		Scan(&host.ID, &host.ZoneID, &host.Name, &host.ManagementAddress, &host.State, &host.CPUs, &host.MemoryBytes, &host.CPUPercent, &host.MemoryUsedBytes, &host.Load1m, &host.Architecture, &host.KVMAvailable, &host.IOMMUEnabled, &host.LibvirtVersion, &host.AgentVersion, &host.LastHeartbeatAt, &host.CreatedAt, &host.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Host{}, catalog.ErrNotFound
		}
		return catalog.Host{}, mapConflict(err)
	}
	return host, nil
}

func (c *Catalog) CreateHostAndEnrollment(ctx context.Context, spec catalog.HostSpec) (catalog.Host, string, string, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ZoneID) || !isValidHostName(spec.Name) {
		return catalog.Host{}, "", "", catalog.ErrInvalidSpecification
	}
	address, err := netip.ParseAddr(spec.ManagementAddress)
	if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
		return catalog.Host{}, "", "", catalog.ErrInvalidSpecification
	}
	hostID, err := newUUID()
	if err != nil {
		return catalog.Host{}, "", "", err
	}
	enrollmentID, err := newUUID()
	if err != nil {
		return catalog.Host{}, "", "", err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return catalog.Host{}, "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	tokenHash := sha256.Sum256(secret[:])
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Host{}, "", "", err
	}
	defer tx.Rollback(context.Background())
	var clusterID string
	if err := tx.QueryRow(ctx, `SELECT cluster_id::text FROM latticeve.installation_identity WHERE singleton=true`).Scan(&clusterID); err != nil {
		return catalog.Host{}, "", "", err
	}
	var host catalog.Host
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, cpus, memory_bytes)
		SELECT $1, z.id, $3, $4::inet, 0, 0 FROM latticeve.zones z WHERE z.id = $2::uuid AND z.state = 'enabled'
		RETURNING id::text, zone_id::text, name, host(management_address), state, cpus, memory_bytes, cpu_percent, memory_used_bytes, load_1m, architecture, kvm_available, iommu_enabled, libvirt_version, agent_version, last_heartbeat_at, created_at, updated_at`,
		hostID, spec.ZoneID, spec.Name, address.String()).
		Scan(&host.ID, &host.ZoneID, &host.Name, &host.ManagementAddress, &host.State, &host.CPUs, &host.MemoryBytes, &host.CPUPercent, &host.MemoryUsedBytes, &host.Load1m, &host.Architecture, &host.KVMAvailable, &host.IOMMUEnabled, &host.LibvirtVersion, &host.AgentVersion, &host.LastHeartbeatAt, &host.CreatedAt, &host.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Host{}, "", "", catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Host{}, "", "", mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_enrollment_tokens (id,host_id,token_hash,expires_at) VALUES ($1,$2,$3,clock_timestamp()+interval '15 minutes')`, enrollmentID, host.ID, tokenHash[:]); err != nil {
		return catalog.Host{}, "", "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Host{}, "", "", err
	}
	return host, clusterID, token, nil
}

func (c *Catalog) IssueHostEnrollment(ctx context.Context, zoneID, hostID string) (string, error) {
	if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) {
		return "", catalog.ErrNotFound
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	hash := sha256.Sum256(secret[:])
	id, err := newUUID()
	if err != nil {
		return "", err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	var state string
	err = tx.QueryRow(ctx, `SELECT h.state FROM latticeve.hosts h JOIN latticeve.zones z ON z.id=h.zone_id WHERE h.id=$1 AND h.zone_id=$2 AND z.state='enabled' FOR UPDATE OF h`, hostID, zoneID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if state != "discovered" {
		return "", catalog.ErrConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_enrollment_tokens SET consumed_at=clock_timestamp() WHERE host_id=$1 AND consumed_at IS NULL`, hostID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_agent_certificates SET revoked_at=clock_timestamp() WHERE host_id=$1 AND revoked_at IS NULL`, hostID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_enrollment_tokens (id,host_id,token_hash,expires_at) VALUES ($1,$2,$3,clock_timestamp()+interval '15 minutes')`, id, hostID, hash[:]); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return token, nil
}

func (c *Catalog) EnrollmentHost(ctx context.Context, token string) (string, error) {
	hash, err := enrollmentTokenHash(token)
	if err != nil {
		return "", catalog.ErrNotFound
	}
	var hostID string
	err = c.pool.QueryRow(ctx, `SELECT h.id::text FROM latticeve.host_enrollment_tokens t JOIN latticeve.hosts h ON h.id=t.host_id JOIN latticeve.zones z ON z.id=h.zone_id
		WHERE t.token_hash=$1 AND t.consumed_at IS NULL AND t.expires_at>clock_timestamp() AND h.state='discovered' AND z.state='enabled'`, hash[:]).Scan(&hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	return hostID, err
}

func activeAgentCAFingerprintTx(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	var fp []byte
	err := tx.QueryRow(ctx, `SELECT COALESCE(
		(SELECT fingerprint FROM latticeve.installation_ca_certificates WHERE state = 'active' LIMIT 1),
		(SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true)
	)`).Scan(&fp)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(fp) != sha256.Size {
		return nil, nil
	}
	return fp, nil
}

func (c *Catalog) ConsumeHostEnrollment(ctx context.Context, token, hostID string, fingerprint []byte, serial string, notAfter time.Time) error {
	hash, err := enrollmentTokenHash(token)
	if err != nil || !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || serial == "" || !notAfter.After(time.Now()) {
		return catalog.ErrNotFound
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var registeredHost string
	var state string
	err = tx.QueryRow(ctx, `SELECT h.id::text,h.state FROM latticeve.host_enrollment_tokens t JOIN latticeve.hosts h ON h.id=t.host_id JOIN latticeve.zones z ON z.id=h.zone_id
		WHERE t.token_hash=$1 AND t.consumed_at IS NULL AND t.expires_at>clock_timestamp() AND z.state='enabled' FOR UPDATE OF t,h,z`, hash[:]).Scan(&registeredHost, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if registeredHost != hostID && !strings.EqualFold(registeredHost, hostID) || state != "discovered" {
		return catalog.ErrConflict
	}
	issuerCA, err := activeAgentCAFingerprintTx(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates (fingerprint,host_id,serial_number,not_after,issuer_ca_fingerprint) VALUES ($1,$2,$3,$4,$5)`, fingerprint, hostID, serial, notAfter, issuerCA); err != nil {
		return mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_enrollment_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1 AND consumed_at IS NULL`, hash[:]); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) RegisterRenewedHostCertificate(ctx context.Context, hostID string, previousFingerprint, fingerprint []byte, serial string, notAfter time.Time) error {
	if !catalog.ValidUUID(hostID) || len(previousFingerprint) != sha256.Size || len(fingerprint) != sha256.Size || subtle.ConstantTimeCompare(previousFingerprint, fingerprint) == 1 || serial == "" || len(serial) > 128 || !notAfter.After(time.Now()) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.hosts WHERE id=$1 FOR UPDATE`, hostID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "discovered" && state != "enabled" && state != "unreachable" {
		return catalog.ErrConflict
	}
	var active bool
	err = tx.QueryRow(ctx, `SELECT c.revoked_at IS NULL AND c.not_after>clock_timestamp()
			AND (
				(c.issuer_ca_fingerprint IS NOT NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.fingerprint = c.issuer_ca_fingerprint AND ca.state = 'retired'
				))
				OR (c.issuer_ca_fingerprint IS NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.state = 'retired'
				))
			)
		FROM latticeve.host_agent_certificates c
		WHERE c.host_id=$1 AND c.fingerprint=$2 FOR SHARE`, hostID, previousFingerprint).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	issuerCA, err := activeAgentCAFingerprintTx(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates (fingerprint,host_id,serial_number,not_after,issuer_ca_fingerprint) VALUES ($1,$2,$3,$4,$5)`, fingerprint, hostID, serial, notAfter, issuerCA); err != nil {
		return mapConflict(err)
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ListHostAssignedVMIDs(ctx context.Context, hostID string) ([]string, error) {
	if !catalog.ValidUUID(hostID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text FROM latticeve.virtual_machines
		WHERE host_id = $1 AND state IN ('queued', 'provisioning', 'running', 'stopped', 'migrating', 'deleting', 'error')
		UNION
		SELECT vm_id::text FROM latticeve.vm_migrations
		WHERE target_host_id = $1 AND state IN ('queued', 'migrating')
		ORDER BY 1`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (c *Catalog) ListHostFencibleVMIDs(ctx context.Context, hostID string) ([]string, error) {
	if !catalog.ValidUUID(hostID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT vm.id::text
		FROM latticeve.virtual_machines vm
		JOIN latticeve.hosts h ON h.id = vm.host_id
		JOIN latticeve.storage_pools sp ON sp.id = vm.storage_pool_id
		WHERE vm.host_id = $1::uuid
			AND vm.state IN ('queued', 'provisioning', 'running', 'migrating')
			AND sp.shared = true
			AND sp.state = 'enabled'
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.host_pci_devices pd
				WHERE pd.attached_vm_id = vm.id
			)
			AND EXISTS (
				SELECT 1 FROM latticeve.hosts peer
				JOIN latticeve.host_storage_pools phsp ON phsp.host_id = peer.id
				WHERE peer.zone_id = h.zone_id
					AND peer.id <> h.id
					AND peer.state = 'enabled'
					AND peer.kvm_available = true
					AND phsp.storage_pool_id = sp.id
					AND phsp.state = 'enabled'
			)
		ORDER BY vm.id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (c *Catalog) RecordHostHeartbeat(ctx context.Context, hostID string, fingerprint []byte, heartbeat catalog.HostHeartbeat) (catalog.Host, error) {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !utf8.ValidString(heartbeat.AgentVersion) || strings.TrimSpace(heartbeat.AgentVersion) == "" || strings.ContainsRune(heartbeat.AgentVersion, '\x00') || len([]rune(heartbeat.AgentVersion)) > 128 ||
		(heartbeat.Architecture != "amd64" && heartbeat.Architecture != "arm64") || heartbeat.CPUs < 1 || heartbeat.CPUs > 65536 || heartbeat.MemoryBytes < 1 ||
		math.IsNaN(heartbeat.CPUPercent) || math.IsInf(heartbeat.CPUPercent, 0) || heartbeat.CPUPercent < 0 || heartbeat.CPUPercent > 100 ||
		heartbeat.MemoryUsedBytes < 0 || heartbeat.MemoryUsedBytes > heartbeat.MemoryBytes ||
		math.IsNaN(heartbeat.Load1m) || math.IsInf(heartbeat.Load1m, 0) || heartbeat.Load1m < 0 || heartbeat.Load1m > 10000 ||
		!utf8.ValidString(heartbeat.LibvirtVersion) || strings.ContainsRune(heartbeat.LibvirtVersion, '\x00') || len([]rune(heartbeat.LibvirtVersion)) > 128 {
		return catalog.Host{}, catalog.ErrInvalidSpecification
	}
	if len(heartbeat.StoragePools) > 64 {
		return catalog.Host{}, catalog.ErrInvalidSpecification
	}
	for _, report := range heartbeat.StoragePools {
		if !catalog.ValidUUID(report.PoolID) || !filepath.IsAbs(report.LocalPath) || strings.ContainsRune(report.LocalPath, '\x00') || len(report.LocalPath) > 1024 ||
			report.CapacityBytes <= 0 || report.AvailableBytes < 0 || report.AvailableBytes > report.CapacityBytes {
			return catalog.Host{}, catalog.ErrInvalidSpecification
		}
	}
	if heartbeat.RunningVMIDsReported {
		if len(heartbeat.RunningVMIDs) > 4096 {
			return catalog.Host{}, catalog.ErrInvalidSpecification
		}
		for _, id := range heartbeat.RunningVMIDs {
			if !catalog.ValidUUID(id) {
				return catalog.Host{}, catalog.ErrInvalidSpecification
			}
		}
	}
	if heartbeat.PCIDevicesReported {
		if len(heartbeat.PCIDevices) > 256 {
			return catalog.Host{}, catalog.ErrInvalidSpecification
		}
		for _, dev := range heartbeat.PCIDevices {
			if !validatePCIDeviceReport(dev) {
				return catalog.Host{}, catalog.ErrInvalidSpecification
			}
		}
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Host{}, err
	}
	defer tx.Rollback(context.Background())
	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.hosts WHERE id=$1 FOR UPDATE`, hostID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Host{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Host{}, err
	}
	if state != "discovered" && state != "enabled" && state != "unreachable" {
		return catalog.Host{}, catalog.ErrConflict
	}
	var certificateActive bool
	var certificateCreatedAt time.Time
	err = tx.QueryRow(ctx, `SELECT c.revoked_at IS NULL AND c.not_after>clock_timestamp()
			AND (
				(c.issuer_ca_fingerprint IS NOT NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.fingerprint = c.issuer_ca_fingerprint AND ca.state = 'retired'
				))
				OR (c.issuer_ca_fingerprint IS NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.state = 'retired'
				))
			), c.created_at
		FROM latticeve.host_agent_certificates c WHERE c.host_id=$1 AND c.fingerprint=$2 FOR SHARE`, hostID, fingerprint).Scan(&certificateActive, &certificateCreatedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !certificateActive {
		return catalog.Host{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Host{}, err
	}
	var host catalog.Host
	eligible := heartbeat.KVMAvailable && strings.TrimSpace(heartbeat.LibvirtVersion) != ""
	newState := state
	if eligible {
		newState = "enabled"
	} else {
		newState = "discovered"
	}
	err = tx.QueryRow(ctx, `UPDATE latticeve.hosts SET state=$2,cpus=$3,memory_bytes=$4,cpu_percent=$5,memory_used_bytes=$6,load_1m=$7,architecture=$8,kvm_available=$9,iommu_enabled=$10,libvirt_version=$11,agent_version=$12,last_heartbeat_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE id=$1 AND state IN ('discovered','enabled','unreachable')
		RETURNING id::text,zone_id::text,name,host(management_address),state,cpus,memory_bytes,cpu_percent,memory_used_bytes,load_1m,architecture,kvm_available,iommu_enabled,libvirt_version,agent_version,last_heartbeat_at,created_at,updated_at`,
		hostID, newState, heartbeat.CPUs, heartbeat.MemoryBytes, heartbeat.CPUPercent, heartbeat.MemoryUsedBytes, heartbeat.Load1m, heartbeat.Architecture, heartbeat.KVMAvailable, heartbeat.IOMMUEnabled, heartbeat.LibvirtVersion, heartbeat.AgentVersion).
		Scan(&host.ID, &host.ZoneID, &host.Name, &host.ManagementAddress, &host.State, &host.CPUs, &host.MemoryBytes, &host.CPUPercent, &host.MemoryUsedBytes, &host.Load1m, &host.Architecture, &host.KVMAvailable, &host.IOMMUEnabled, &host.LibvirtVersion, &host.AgentVersion, &host.LastHeartbeatAt, &host.CreatedAt, &host.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Host{}, catalog.ErrConflict
	}
	if err != nil {
		return catalog.Host{}, err
	}
	// Once the replacement certificate is observed on a heartbeat, retire older
	// certificates for this host. Comparing creation times keeps an old
	// certificate's in-flight heartbeat from revoking a newer replacement.
	certNeedsRetireCheck := c.shouldRetireOlderHostCerts(host.ID, fingerprint)
	if certNeedsRetireCheck {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.host_agent_certificates
			SET revoked_at=clock_timestamp()
			WHERE host_id=$1 AND fingerprint<>$2 AND revoked_at IS NULL AND created_at < $3`,
			hostID, fingerprint, certificateCreatedAt); err != nil {
			return catalog.Host{}, err
		}
	}
	heartbeatNow := time.Now()
	var pciHash [sha256.Size]byte
	pciSyncedThisHeartbeat := false
	if heartbeat.PCIDevicesReported {
		reportedAddrs := make([]string, 0, len(heartbeat.PCIDevices))
		sortedPCI := append([]catalog.HostPCIDeviceReport(nil), heartbeat.PCIDevices...)
		sort.Slice(sortedPCI, func(i, j int) bool { return sortedPCI[i].PCIAddress < sortedPCI[j].PCIAddress })
		pciHash = hashHostPCIDevices(sortedPCI)
		pciSyncedThisHeartbeat = c.shouldSyncHostPCIDevices(host.ID, pciHash, heartbeatNow)
		if pciSyncedThisHeartbeat {
			if len(sortedPCI) > 0 {
				n := len(sortedPCI)
				ids := make([]string, n)
				vendorIDs := make([]string, n)
				deviceIDs := make([]string, n)
				pciClasses := make([]string, n)
				deviceTypes := make([]string, n)
				vendorNames := make([]string, n)
				deviceNames := make([]string, n)
				iommuGroups := make([]int32, n)
				drivers := make([]string, n)
				vfioBounds := make([]bool, n)
				initEnables := make([]bool, n)
				for i, dev := range sortedPCI {
					devID, idErr := newUUID()
					if idErr != nil {
						return catalog.Host{}, idErr
					}
					ids[i] = devID
					reportedAddrs = append(reportedAddrs, dev.PCIAddress)
					vendorIDs[i] = dev.VendorID
					deviceIDs[i] = dev.DeviceID
					pciClasses[i] = dev.PCIClass
					deviceTypes[i] = dev.DeviceType
					vendorNames[i] = dev.VendorName
					deviceNames[i] = dev.DeviceName
					iommuGroups[i] = int32(dev.IOMMUGroup)
					drivers[i] = dev.Driver
					vfioBounds[i] = dev.VFIOBound
					initEnables[i] = dev.VFIOBound && dev.IOMMUGroup >= 0
				}
				if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_pci_devices AS d
						(id, host_id, pci_address, vendor_id, device_id, pci_class, device_type, vendor_name, device_name, iommu_group, driver, vfio_bound, passthrough_enabled, present, last_seen_at, updated_at)
					SELECT u.id, $1::uuid, u.pci_address, u.vendor_id, u.device_id, u.pci_class, u.device_type, u.vendor_name, u.device_name, u.iommu_group, u.driver, u.vfio_bound, u.passthrough_enabled, true, clock_timestamp(), clock_timestamp()
					FROM unnest(
						$2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[],
						$7::text[], $8::text[], $9::text[], $10::integer[], $11::text[],
						$12::boolean[], $13::boolean[]
					) AS u(id, pci_address, vendor_id, device_id, pci_class, device_type, vendor_name, device_name, iommu_group, driver, vfio_bound, passthrough_enabled)
					ON CONFLICT (host_id, pci_address) DO UPDATE SET
						vendor_id = EXCLUDED.vendor_id,
						device_id = EXCLUDED.device_id,
						pci_class = EXCLUDED.pci_class,
						device_type = EXCLUDED.device_type,
						vendor_name = EXCLUDED.vendor_name,
						device_name = EXCLUDED.device_name,
						iommu_group = EXCLUDED.iommu_group,
						driver = EXCLUDED.driver,
						vfio_bound = EXCLUDED.vfio_bound,
						passthrough_enabled = CASE
							WHEN d.vendor_id <> EXCLUDED.vendor_id
								OR d.device_id <> EXCLUDED.device_id
								OR d.pci_class <> EXCLUDED.pci_class
							THEN EXCLUDED.passthrough_enabled
							ELSE d.passthrough_enabled
						END,
						attached_vm_id = CASE
							WHEN d.vendor_id <> EXCLUDED.vendor_id
								OR d.device_id <> EXCLUDED.device_id
								OR d.pci_class <> EXCLUDED.pci_class
							THEN NULL
							ELSE d.attached_vm_id
						END,
						attached_project_id = CASE
							WHEN d.vendor_id <> EXCLUDED.vendor_id
								OR d.device_id <> EXCLUDED.device_id
								OR d.pci_class <> EXCLUDED.pci_class
							THEN NULL
							ELSE d.attached_project_id
						END,
						present = true,
						last_seen_at = clock_timestamp(),
						updated_at = clock_timestamp()`,
					host.ID, ids, reportedAddrs, vendorIDs, deviceIDs, pciClasses, deviceTypes,
					vendorNames, deviceNames, iommuGroups, drivers, vfioBounds, initEnables); err != nil {
					return catalog.Host{}, err
				}
			}
			if len(reportedAddrs) == 0 {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
					SET present = false, updated_at = clock_timestamp()
					WHERE host_id = $1::uuid AND present = true`, host.ID); err != nil {
					return catalog.Host{}, err
				}
			} else {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
					SET present = false, updated_at = clock_timestamp()
					WHERE host_id = $1::uuid AND present = true AND NOT (pci_address = ANY($2::text[]))`, host.ID, reportedAddrs); err != nil {
					return catalog.Host{}, err
				}
			}
		}
	}
	sortedPools := append([]catalog.HostStoragePoolReport(nil), heartbeat.StoragePools...)
	sort.Slice(sortedPools, func(i, j int) bool { return sortedPools[i].PoolID < sortedPools[j].PoolID })
	for _, report := range sortedPools {
		poolState := "unreachable"
		if report.Reachable {
			poolState = "enabled"
		}
		var updatedPoolID, curState string
		var shared bool
		var curCap, curAvail int64
		var curLastReported *time.Time
		err := tx.QueryRow(ctx, `SELECT id::text, shared, state, capacity_bytes, available_bytes, last_reported_at
			FROM latticeve.storage_pools WHERE id=$1 AND zone_id=$2`,
			report.PoolID, host.ZoneID).Scan(&updatedPoolID, &shared, &curState, &curCap, &curAvail, &curLastReported)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return catalog.Host{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.host_storage_pools
			(host_id, storage_pool_id, local_path, capacity_bytes, available_bytes, state, last_reported_at)
			VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())
			ON CONFLICT (host_id, storage_pool_id) DO UPDATE SET
				local_path=EXCLUDED.local_path,
				capacity_bytes=EXCLUDED.capacity_bytes,
				available_bytes=EXCLUDED.available_bytes,
				state=CASE WHEN latticeve.host_storage_pools.state='disabled' THEN 'disabled' ELSE EXCLUDED.state END,
				last_reported_at=clock_timestamp()`,
			host.ID, updatedPoolID, filepath.Clean(report.LocalPath), report.CapacityBytes, report.AvailableBytes, poolState); err != nil {
			return catalog.Host{}, err
		}
		effectiveReachable := report.Reachable
		if shared && !report.Reachable {
			var otherHealthy bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM latticeve.host_storage_pools hsp
				JOIN latticeve.hosts h ON h.id = hsp.host_id
				WHERE hsp.storage_pool_id = $1 AND hsp.host_id <> $2
					AND hsp.state = 'enabled' AND h.state = 'enabled'
			)`, updatedPoolID, host.ID).Scan(&otherHealthy); err != nil {
				return catalog.Host{}, err
			}
			if otherHealthy {
				effectiveReachable = true
			}
		}
		targetState := "unreachable"
		if effectiveReachable {
			targetState = "enabled"
		}
		availDelta := curAvail - report.AvailableBytes
		if availDelta < 0 {
			availDelta = -availDelta
		}
		skipSharedUpdate := shared &&
			curState != "disabled" &&
			curState == targetState &&
			curLastReported != nil &&
			time.Since(*curLastReported) < 15*time.Second &&
			curCap == report.CapacityBytes &&
			availDelta < (64<<20)
		if !skipSharedUpdate {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools
				SET capacity_bytes=$2, available_bytes=$3,
					state=CASE WHEN state='disabled' THEN 'disabled' WHEN $4 THEN 'enabled' ELSE 'unreachable' END,
					last_reported_at=clock_timestamp(), updated_at=clock_timestamp()
				WHERE id=$1`, updatedPoolID, report.CapacityBytes, report.AvailableBytes, effectiveReachable); err != nil {
				return catalog.Host{}, err
			}
		}
	}
	metricsWrittenToDB := false
	metricsObservedAt := time.Now()
	if len(heartbeat.VMMetrics) > 0 {
		writeMetricsToDB := true
		if c.cache != nil && c.cache.Backend() == "valkey" {
			if c.writeVMMetricsToCache(ctx, heartbeat.VMMetrics, metricsObservedAt) == nil {
				writeMetricsToDB = c.shouldFlushVMMetricsToDB(host.ID, metricsObservedAt)
			}
		}
		if writeMetricsToDB {
			n := len(heartbeat.VMMetrics)
			vmIDs := make([]string, n)
			cpuPcts := make([]float64, n)
			memUsed := make([]int64, n)
			memTotal := make([]int64, n)
			for i, m := range heartbeat.VMMetrics {
				vmIDs[i] = m.VMID
				cpuPcts[i] = m.CPUPercent
				memUsed[i] = m.MemoryUsedBytes
				memTotal[i] = m.MemoryTotalBytes
			}
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.vm_metrics (vm_id, host_id, cpu_percent, memory_used_bytes, memory_total_bytes, observed_at)
				SELECT vm.id, $1::uuid, u.cpu_percent, u.memory_used_bytes, u.memory_total_bytes, clock_timestamp()
				FROM unnest($2::uuid[], $3::double precision[], $4::bigint[], $5::bigint[]) AS u(vm_id, cpu_percent, memory_used_bytes, memory_total_bytes)
				JOIN latticeve.virtual_machines vm ON vm.id = u.vm_id AND vm.host_id = $1::uuid AND vm.state <> 'deleted'
				ON CONFLICT (vm_id) DO UPDATE SET
					host_id=EXCLUDED.host_id,
					cpu_percent=EXCLUDED.cpu_percent,
					memory_used_bytes=EXCLUDED.memory_used_bytes,
					memory_total_bytes=EXCLUDED.memory_total_bytes,
					observed_at=clock_timestamp()`,
				host.ID, vmIDs, cpuPcts, memUsed, memTotal); err != nil {
				return catalog.Host{}, err
			}
			metricsWrittenToDB = true
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Host{}, err
	}
	if certNeedsRetireCheck {
		c.markHostCertObserved(host.ID, fingerprint)
	}
	if heartbeat.PCIDevicesReported && pciSyncedThisHeartbeat {
		c.markHostPCIDevicesSynced(host.ID, pciHash, heartbeatNow)
	}
	if metricsWrittenToDB && c.cache != nil && c.cache.Backend() == "valkey" {
		c.markVMMetricsFlushed(host.ID, metricsObservedAt)
	}
	if heartbeat.RunningVMIDsReported && host.State == "enabled" {
		if err := c.reconcileHostRunningVMs(ctx, host.ID, heartbeat.RunningVMIDs); err != nil {
			return host, err
		}
	}
	return host, nil
}

func (c *Catalog) reconcileHostRunningVMs(ctx context.Context, hostID string, runningVMIDs []string) error {
	grace := c.vmReconcileGrace
	if grace <= 0 {
		grace = 20 * time.Second
	}
	normalized := make([]string, 0, len(runningVMIDs))
	seen := make(map[string]struct{}, len(runningVMIDs))
	for _, id := range runningVMIDs {
		lower := strings.ToLower(strings.TrimSpace(id))
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		normalized = append(normalized, lower)
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.virtual_machines vm
		SET state = 'stopped', updated_at = clock_timestamp()
		FROM latticeve.hosts h
		WHERE vm.host_id = $1::uuid
			AND h.id = vm.host_id
			AND h.state = 'enabled'
			AND vm.state = 'running'
			AND vm.updated_at < clock_timestamp() - ($2::double precision * interval '1 microsecond')
			AND NOT (vm.id = ANY($3::uuid[]))
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.jobs j
				WHERE j.project_id = vm.project_id AND j.status IN ('queued', 'running')
					AND (
						j.resource_id = vm.id
						OR (j.resource_type = 'storage' AND (
							j.request->>'vm_id' = vm.id::text
							OR j.request->>'source_vm_id' = vm.id::text
						))
					)
			)
			AND NOT EXISTS (
				SELECT 1 FROM latticeve.vm_migrations m
				WHERE m.vm_id = vm.id AND m.state IN ('queued', 'migrating')
			)`, hostID, grace.Microseconds(), normalized)
	return err
}

func enrollmentTokenHash(token string) ([32]byte, error) {
	var zero [32]byte
	secret, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(secret) != 32 {
		return zero, errors.New("invalid enrollment token")
	}
	return sha256.Sum256(secret), nil
}

func (c *Catalog) ListStoragePools(ctx context.Context, zoneID string) ([]catalog.StoragePool, error) {
	if !catalog.ValidUUID(zoneID) {
		return nil, catalog.ErrNotFound
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id = $1::uuid)`, zoneID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, catalog.ErrNotFound
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, zone_id::text, name, backend, shared, backend_config, coalesce(octet_length(backend_secret_enc), 0) > 0, capacity_bytes, available_bytes, reserved_bytes, state, last_reported_at, created_at, updated_at
		FROM latticeve.storage_pools WHERE zone_id = $1::uuid ORDER BY name, id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pools := make([]catalog.StoragePool, 0)
	for rows.Next() {
		var pool catalog.StoragePool
		var rawConfig []byte
		if err := rows.Scan(&pool.ID, &pool.ZoneID, &pool.Name, &pool.Backend, &pool.Shared, &rawConfig, &pool.HasSecret, &pool.CapacityBytes, &pool.AvailableBytes, &pool.ReservedBytes, &pool.State, &pool.LastReportedAt, &pool.CreatedAt, &pool.UpdatedAt); err != nil {
			return nil, err
		}
		cfg, err := decodeStoragePoolBackendConfig(rawConfig)
		if err != nil {
			return nil, err
		}
		pool.BackendConfig = cfg
		pools = append(pools, pool)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pools, nil
}

func (c *Catalog) CreateStoragePool(ctx context.Context, spec catalog.StoragePoolSpec) (catalog.StoragePool, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ZoneID) || spec.Name == "" || len([]rune(spec.Name)) > 128 || spec.CapacityBytes <= 0 || (spec.Backend != "directory" && spec.Backend != "nfs" && spec.Backend != "lvm" && spec.Backend != "ceph") {
		return catalog.StoragePool{}, errors.New("invalid storage pool specification")
	}
	id, err := newUUID()
	if err != nil {
		return catalog.StoragePool{}, err
	}
	configJSON := []byte("{}")
	if spec.BackendConfig != nil {
		encoded, err := json.Marshal(spec.BackendConfig)
		if err != nil {
			return catalog.StoragePool{}, err
		}
		configJSON = encoded
	}
	var secretEnc []byte
	if spec.BackendSecret != "" {
		secretEnc, err = encryptScopedBlob("storage_pool", "storage_pools:backend_secret:"+id, spec.BackendSecret)
		if err != nil {
			return catalog.StoragePool{}, err
		}
	}
	var pool catalog.StoragePool
	var rawConfig []byte
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.storage_pools (id, zone_id, name, backend, shared, backend_config, backend_secret_enc, capacity_bytes, available_bytes, state)
		SELECT $1, z.id, $3, $4, $5, $6::jsonb, $7, $8, 0, 'unreachable' FROM latticeve.zones z WHERE z.id = $2::uuid AND z.state = 'enabled'
		RETURNING id::text, zone_id::text, name, backend, shared, backend_config, coalesce(octet_length(backend_secret_enc), 0) > 0, capacity_bytes, available_bytes, reserved_bytes, state, last_reported_at, created_at, updated_at`, id, spec.ZoneID, spec.Name, spec.Backend, spec.Shared, configJSON, secretEnc, spec.CapacityBytes).
		Scan(&pool.ID, &pool.ZoneID, &pool.Name, &pool.Backend, &pool.Shared, &rawConfig, &pool.HasSecret, &pool.CapacityBytes, &pool.AvailableBytes, &pool.ReservedBytes, &pool.State, &pool.LastReportedAt, &pool.CreatedAt, &pool.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.StoragePool{}, catalog.ErrNotFound
		}
		return catalog.StoragePool{}, mapConflict(err)
	}
	cfg, err := decodeStoragePoolBackendConfig(rawConfig)
	if err != nil {
		return catalog.StoragePool{}, err
	}
	pool.BackendConfig = cfg
	return pool, nil
}

func (c *Catalog) storageSecretKey(ctx context.Context) ([32]byte, error) {
	master, err := masterSecretKey()
	if err != nil {
		return [32]byte{}, err
	}
	return legacyMasterKey(master), nil
}

func decodeStoragePoolBackendConfig(raw []byte) (*catalog.StoragePoolBackendConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var cfg catalog.StoragePoolBackendConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg == (catalog.StoragePoolBackendConfig{}) {
		return nil, nil
	}
	return &cfg, nil
}

func (c *Catalog) ListTemplates(ctx context.Context) ([]catalog.Template, error) {
	return c.listTemplatesQuery(ctx, `SELECT `+templateColumns+`
		FROM latticeve.templates WHERE project_id IS NULL ORDER BY name, id`)
}

func (c *Catalog) ListProjectTemplates(ctx context.Context, projectID string) ([]catalog.Template, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	return c.listTemplatesQuery(ctx, `SELECT `+templateColumns+`
		FROM latticeve.templates WHERE project_id IS NULL OR project_id = $1::uuid ORDER BY (project_id IS NULL), name, id`, projectID)
}

const templateColumns = `id::text, coalesce(project_id::text, ''), name, image_ref, os_type, format, architecture, firmware, tpm_enabled, minimum_cpus, minimum_memory_bytes, coalesce(raw_size_bytes, 0), coalesce(encode(raw_sha256, 'hex'), ''), import_error, state, coalesce(source_vm_id::text, ''), official_k3s, k3s_version, kernel_version, cilium_version, created_at, updated_at, source_url, source_sha256, kernel_url, kernel_sha256`

func scanTemplate(row interface{ Scan(...any) error }) (catalog.Template, error) {
	var item catalog.Template
	err := row.Scan(&item.ID, &item.ProjectID, &item.Name, &item.ImageRef, &item.OSType, &item.Format, &item.Architecture,
		&item.Firmware, &item.TPMEnabled,
		&item.MinimumCPUs, &item.MinimumMemoryBytes, &item.RawSizeBytes, &item.RawSHA256, &item.ImportError,
		&item.State, &item.SourceVMID, &item.OfficialK3s, &item.K3sVersion, &item.KernelVersion, &item.CiliumVersion,
		&item.CreatedAt, &item.UpdatedAt, &item.SourceURL, &item.SourceSHA256, &item.KernelURL, &item.KernelSHA256)
	if err == nil {
		item.Importing = item.State == "preparing" && (strings.TrimSpace(item.SourceURL) != "" || strings.TrimSpace(item.SourceVMID) != "")
	}
	return item, err
}

func (c *Catalog) listTemplatesQuery(ctx context.Context, query string, args ...any) ([]catalog.Template, error) {
	rows, err := c.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Template, 0)
	for rows.Next() {
		item, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *Catalog) CreateTemplate(ctx context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	return c.createTemplateInternal(ctx, spec)
}

func (c *Catalog) CreateProjectTemplate(ctx context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	if !catalog.ValidUUID(spec.ProjectID) {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	return c.createTemplateInternal(ctx, spec)
}

func (c *Catalog) TemplateOwnedByProject(ctx context.Context, projectID, templateID string) (bool, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(templateID) {
		return false, catalog.ErrInvalidSpecification
	}
	var owned bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.templates WHERE id = $1 AND project_id = $2)`, templateID, projectID).Scan(&owned)
	return owned, err
}

func scanInsertedTemplate(row pgx.Row) (catalog.Template, error) {
	return scanTemplate(row)
}

func (c *Catalog) createTemplateInternal(ctx context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	spec.Name, spec.ImageRef, spec.OSType = strings.TrimSpace(spec.Name), strings.TrimSpace(spec.ImageRef), strings.TrimSpace(spec.OSType)
	spec.Format = strings.TrimSpace(spec.Format)
	if spec.Format == "" {
		spec.Format = "raw"
	}
	spec.Architecture = strings.TrimSpace(spec.Architecture)
	if spec.Architecture == "" {
		spec.Architecture = "amd64"
	}
	spec.Firmware = strings.ToLower(strings.TrimSpace(spec.Firmware))
	if spec.Firmware == "" {
		spec.Firmware = "bios"
	}
	if spec.Firmware != "bios" && spec.Firmware != "uefi" && spec.Firmware != "uefi_secure" {
		return catalog.Template{}, fmt.Errorf("%w: firmware must be bios, uefi, or uefi_secure", catalog.ErrInvalidSpecification)
	}
	if spec.Format == "firecracker_ext4" && (spec.Firmware != "bios" || spec.TPMEnabled) {
		return catalog.Template{}, fmt.Errorf("%w: UEFI firmware and vTPM are only supported for KVM (raw) templates, not Firecracker", catalog.ErrInvalidSpecification)
	}
	if spec.Name == "" || len([]rune(spec.Name)) > 128 || spec.ImageRef == "" || len(spec.ImageRef) > 2048 || spec.OSType == "" || len([]rune(spec.OSType)) > 128 || (spec.Format != "raw" && spec.Format != "firecracker_ext4") || (spec.Architecture != "amd64" && spec.Architecture != "arm64") || spec.MinimumCPUs <= 0 || spec.MinimumMemoryBytes <= 0 {
		return catalog.Template{}, errors.New("invalid template specification")
	}
	spec.SourceURL = strings.TrimSpace(spec.SourceURL)
	spec.SourceSHA256 = strings.ToLower(strings.TrimSpace(spec.SourceSHA256))
	spec.K3sVersion = strings.TrimSpace(spec.K3sVersion)
	if len(spec.SourceURL) > 2048 || strings.ContainsRune(spec.SourceURL, '\x00') || len(spec.SourceSHA256) > 64 || strings.ContainsRune(spec.SourceSHA256, '\x00') {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	if spec.K3sVersion != "" && !k3s.ValidK3sVersion(spec.K3sVersion) {
		return catalog.Template{}, fmt.Errorf("%w: k3s_version %q is invalid (expected e.g. v1.32.1+k3s1)", catalog.ErrInvalidSpecification, spec.K3sVersion)
	}
	id, err := newUUID()
	if err != nil {
		return catalog.Template{}, err
	}
	const insertTemplate = `INSERT INTO latticeve.templates (id, project_id, name, image_ref, os_type, format, architecture, firmware, tpm_enabled, minimum_cpus, minimum_memory_bytes, state, source_url, source_sha256, k3s_version)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'preparing', $12, $13, $14)
		RETURNING ` + templateColumns
	if spec.ProjectID != "" {
		tx, err := c.pool.Begin(ctx)
		if err != nil {
			return catalog.Template{}, err
		}
		defer tx.Rollback(context.Background())
		var lockedProject string
		err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id=$1 FOR UPDATE`, spec.ProjectID).Scan(&lockedProject)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Template{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.Template{}, err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.templates WHERE project_id=$1`, spec.ProjectID).Scan(&count); err != nil {
			return catalog.Template{}, err
		}
		if count >= maxProjectTemplates {
			return catalog.Template{}, catalog.ErrQuotaExceeded
		}
		item, err := scanInsertedTemplate(tx.QueryRow(ctx, insertTemplate,
			id, nullableText(spec.ProjectID), spec.Name, spec.ImageRef, spec.OSType, spec.Format, spec.Architecture, spec.Firmware, spec.TPMEnabled, spec.MinimumCPUs, spec.MinimumMemoryBytes, spec.SourceURL, spec.SourceSHA256, spec.K3sVersion))
		if err != nil {
			return catalog.Template{}, mapConflict(err)
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Template{}, err
		}
		return item, nil
	}
	item, err := scanInsertedTemplate(c.pool.QueryRow(ctx, insertTemplate,
		id, nullableText(spec.ProjectID), spec.Name, spec.ImageRef, spec.OSType, spec.Format, spec.Architecture, spec.Firmware, spec.TPMEnabled, spec.MinimumCPUs, spec.MinimumMemoryBytes, spec.SourceURL, spec.SourceSHA256, spec.K3sVersion))
	if err != nil {
		return catalog.Template{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) ListVMOfferings(ctx context.Context) ([]catalog.VMOffering, error) {
	return c.listVMOfferingsQuery(ctx, `SELECT id::text, coalesce(project_id::text, ''), name, cpus, memory_bytes, root_disk_bytes, state, created_at, updated_at
		FROM latticeve.vm_offerings WHERE project_id IS NULL ORDER BY name, id`)
}

func (c *Catalog) ListProjectVMOfferings(ctx context.Context, projectID string) ([]catalog.VMOffering, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	return c.listVMOfferingsQuery(ctx, `SELECT id::text, coalesce(project_id::text, ''), name, cpus, memory_bytes, root_disk_bytes, state, created_at, updated_at
		FROM latticeve.vm_offerings WHERE project_id IS NULL OR project_id = $1::uuid ORDER BY (project_id IS NULL), name, id`, projectID)
}

func (c *Catalog) listVMOfferingsQuery(ctx context.Context, query string, args ...any) ([]catalog.VMOffering, error) {
	rows, err := c.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.VMOffering, 0)
	for rows.Next() {
		var item catalog.VMOffering
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.CPUs, &item.MemoryBytes, &item.RootDiskBytes, &item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *Catalog) CreateVMOffering(ctx context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	return c.createVMOfferingInternal(ctx, spec)
}

func (c *Catalog) CreateProjectVMOffering(ctx context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	if !catalog.ValidUUID(spec.ProjectID) {
		return catalog.VMOffering{}, catalog.ErrInvalidSpecification
	}
	return c.createVMOfferingInternal(ctx, spec)
}

func (c *Catalog) createVMOfferingInternal(ctx context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" || len([]rune(spec.Name)) > 128 || spec.CPUs <= 0 || spec.MemoryBytes <= 0 || spec.RootDiskBytes <= 0 {
		return catalog.VMOffering{}, errors.New("invalid VM offering specification")
	}
	id, err := newUUID()
	if err != nil {
		return catalog.VMOffering{}, err
	}
	var item catalog.VMOffering
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.vm_offerings (id, project_id, name, cpus, memory_bytes, root_disk_bytes)
		VALUES ($1, $2::uuid, $3, $4, $5, $6)
		RETURNING id::text, coalesce(project_id::text, ''), name, cpus, memory_bytes, root_disk_bytes, state, created_at, updated_at`,
		id, nullableText(spec.ProjectID), spec.Name, spec.CPUs, spec.MemoryBytes, spec.RootDiskBytes).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.CPUs, &item.MemoryBytes, &item.RootDiskBytes, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.VMOffering{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) ListNetworks(ctx context.Context, projectID string) ([]catalog.Network, error) {
	items, err := networking.NewStore(c.pool).ListNetworks(ctx, projectID)
	if err != nil {
		return nil, err
	}
	result := make([]catalog.Network, 0, len(items))
	for _, item := range items {
		result = append(result, catalogNetwork(item))
	}
	return result, nil
}

func (c *Catalog) CreateNetwork(ctx context.Context, spec catalog.NetworkSpec) (catalog.Network, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Network{}, err
	}
	item, err := networking.NewStore(c.pool).CreateNetwork(ctx, networking.NetworkSpec{
		ID: id, ProjectID: spec.ProjectID, ZoneID: spec.ZoneID, OfferingID: spec.OfferingID, VPCID: spec.VPCID, Name: spec.Name,
		Topology: spec.Topology, DHCP4Enabled: spec.DHCP4Enabled, DHCP6Enabled: spec.DHCP6Enabled, RAEnabled: spec.RAEnabled,
		IPv4CIDR: spec.IPv4CIDR, IPv4Gateway: spec.IPv4Gateway, IPv6Prefix: spec.IPv6Prefix, IPv6Gateway: spec.IPv6Gateway,
		ProviderNetworkID: spec.ProviderNetworkID, ExternalProviderNetworkID: spec.ExternalProviderNetworkID,
	})
	if err != nil {
		return catalog.Network{}, mapNetworkingErr(err)
	}
	return catalogNetwork(item), nil
}

func (c *Catalog) DeleteNetwork(ctx context.Context, projectID, networkID string) (catalog.Network, error) {
	item, err := networking.NewStore(c.pool).DeleteNetwork(ctx, projectID, networkID)
	if err != nil {
		return catalog.Network{}, mapNetworkingErr(err)
	}
	return catalogNetwork(item), nil
}

func (c *Catalog) ListNetworkOfferings(ctx context.Context) ([]catalog.NetworkOffering, error) {
	return c.listNetworkOfferingsQuery(ctx, `SELECT id::text, coalesce(project_id::text, ''), name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled, state, created_at, updated_at
		FROM latticeve.network_offerings WHERE project_id IS NULL ORDER BY name, id`)
}

func (c *Catalog) ListProjectNetworkOfferings(ctx context.Context, projectID string) ([]catalog.NetworkOffering, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	return c.listNetworkOfferingsQuery(ctx, `SELECT id::text, coalesce(project_id::text, ''), name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled, state, created_at, updated_at
		FROM latticeve.network_offerings WHERE project_id IS NULL OR project_id = $1::uuid ORDER BY (project_id IS NULL), name, id`, projectID)
}

func (c *Catalog) listNetworkOfferingsQuery(ctx context.Context, query string, args ...any) ([]catalog.NetworkOffering, error) {
	rows, err := c.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.NetworkOffering, 0)
	for rows.Next() {
		var item catalog.NetworkOffering
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.Topology, &item.IPv4Enabled, &item.IPv6Enabled, &item.DHCP4Enabled, &item.DHCP6Enabled, &item.RAEnabled, &item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *Catalog) CreateNetworkOffering(ctx context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	return c.createNetworkOfferingInternal(ctx, spec)
}

func (c *Catalog) CreateProjectNetworkOffering(ctx context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	if !catalog.ValidUUID(spec.ProjectID) {
		return catalog.NetworkOffering{}, catalog.ErrInvalidSpecification
	}
	return c.createNetworkOfferingInternal(ctx, spec)
}

func (c *Catalog) createNetworkOfferingInternal(ctx context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" || len([]rune(spec.Name)) > 128 || (spec.Topology != "l2" && spec.Topology != "routed") || !spec.IPv4Enabled && !spec.IPv6Enabled || spec.DHCP4Enabled && !spec.IPv4Enabled || spec.DHCP6Enabled && !spec.IPv6Enabled || spec.RAEnabled && !spec.IPv6Enabled {
		return catalog.NetworkOffering{}, errors.New("invalid network offering specification")
	}
	id, err := newUUID()
	if err != nil {
		return catalog.NetworkOffering{}, err
	}
	var item catalog.NetworkOffering
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.network_offerings (id, project_id, name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled)
		VALUES ($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9) RETURNING id::text, coalesce(project_id::text, ''), name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled, state, created_at, updated_at`,
		id, nullableText(spec.ProjectID), spec.Name, spec.Topology, spec.IPv4Enabled, spec.IPv6Enabled, spec.DHCP4Enabled, spec.DHCP6Enabled, spec.RAEnabled).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Topology, &item.IPv4Enabled, &item.IPv6Enabled, &item.DHCP4Enabled, &item.DHCP6Enabled, &item.RAEnabled, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.NetworkOffering{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) ListProviderNetworks(ctx context.Context, zoneID string) ([]catalog.ProviderNetwork, error) {
	if !catalog.ValidUUID(zoneID) {
		return nil, catalog.ErrNotFound
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id=$1::uuid)`, zoneID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, catalog.ErrNotFound
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, zone_id::text, name, physical_network, vlan_id, mtu, coalesce(ipv4_cidr::text,''), coalesce(host(ipv4_gateway),''), coalesce(host(ipv4_allocation_start),''), coalesce(host(ipv4_allocation_end),''), coalesce(ipv6_prefix::text,''), coalesce(host(ipv6_gateway),''), state, created_at, updated_at FROM latticeve.provider_networks WHERE zone_id=$1::uuid ORDER BY name,id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.ProviderNetwork, 0)
	for rows.Next() {
		var item catalog.ProviderNetwork
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.Name, &item.PhysicalNetwork, &item.VLANID, &item.MTU, &item.IPv4CIDR, &item.IPv4Gateway, &item.IPv4AllocationStart, &item.IPv4AllocationEnd, &item.IPv6Prefix, &item.IPv6Gateway, &item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *Catalog) CreateProviderNetwork(ctx context.Context, spec catalog.ProviderNetworkSpec) (catalog.ProviderNetwork, error) {
	spec.Name, spec.PhysicalNetwork = strings.TrimSpace(spec.Name), strings.TrimSpace(spec.PhysicalNetwork)
	if !catalog.ValidUUID(spec.ZoneID) || spec.Name == "" || len([]rune(spec.Name)) > 128 || spec.PhysicalNetwork == "" || len([]rune(spec.PhysicalNetwork)) > 128 || spec.VLANID < 0 || spec.VLANID > 4094 || spec.MTU < 576 || spec.MTU > 9216 {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	v4, err := validateProviderIPv4(spec.IPv4CIDR, spec.IPv4Gateway, spec.IPv4AllocationStart, spec.IPv4AllocationEnd)
	if err != nil {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	v6, err := validateProviderIPv6(spec.IPv6Prefix, spec.IPv6Gateway)
	if err != nil || v4 == "" && v6 == "" {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	id, err := newUUID()
	if err != nil {
		return catalog.ProviderNetwork{}, err
	}
	var item catalog.ProviderNetwork
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.provider_networks (id,zone_id,name,physical_network,vlan_id,mtu,ipv4_cidr,ipv4_gateway,ipv4_allocation_start,ipv4_allocation_end,ipv6_prefix,ipv6_gateway,state)
		SELECT $1,z.id,$3,$4,$5,$6,$7::cidr,$8::inet,$9::inet,$10::inet,$11::cidr,$12::inet,'disabled' FROM latticeve.zones z WHERE z.id=$2::uuid AND z.state='enabled'
		RETURNING id::text,zone_id::text,name,physical_network,vlan_id,mtu,coalesce(ipv4_cidr::text,''),coalesce(host(ipv4_gateway),''),coalesce(host(ipv4_allocation_start),''),coalesce(host(ipv4_allocation_end),''),coalesce(ipv6_prefix::text,''),coalesce(host(ipv6_gateway),''),state,created_at,updated_at`,
		id, spec.ZoneID, spec.Name, spec.PhysicalNetwork, spec.VLANID, spec.MTU, nullableText(v4), nullableText(spec.IPv4Gateway), nullableText(spec.IPv4AllocationStart), nullableText(spec.IPv4AllocationEnd), nullableText(v6), nullableText(spec.IPv6Gateway)).
		Scan(&item.ID, &item.ZoneID, &item.Name, &item.PhysicalNetwork, &item.VLANID, &item.MTU, &item.IPv4CIDR, &item.IPv4Gateway, &item.IPv4AllocationStart, &item.IPv4AllocationEnd, &item.IPv6Prefix, &item.IPv6Gateway, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ProviderNetwork{}, catalog.ErrNotFound
		}
		return catalog.ProviderNetwork{}, mapConflict(err)
	}
	return item, nil
}

func nullableText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func validateProviderIPv4(cidrText, gatewayText, startText, endText string) (string, error) {
	if cidrText == "" {
		if gatewayText != "" || startText != "" || endText != "" {
			return "", errors.New("IPv4 settings require a CIDR")
		}
		return "", nil
	}
	prefix, err := netip.ParsePrefix(cidrText)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return "", errors.New("invalid IPv4 CIDR")
	}
	var gateway netip.Addr
	if gatewayText != "" {
		gateway, err = netip.ParseAddr(gatewayText)
		if err != nil || !gateway.Is4() || gateway.IsUnspecified() || gateway.IsMulticast() || !prefix.Contains(gateway) {
			return "", errors.New("invalid IPv4 gateway")
		}
	}
	if (startText == "") != (endText == "") {
		return "", errors.New("allocation range needs both bounds")
	}
	if startText != "" {
		start, e1 := netip.ParseAddr(startText)
		end, e2 := netip.ParseAddr(endText)
		if e1 != nil || e2 != nil || !start.Is4() || !end.Is4() || start.IsUnspecified() || end.IsUnspecified() || start.IsMulticast() || end.IsMulticast() || !prefix.Contains(start) || !prefix.Contains(end) || prefix.Bits() < 31 && (start == prefix.Addr() || end == lastAddr(prefix)) || start.Compare(end) > 0 || gateway.IsValid() && gateway.Compare(start) >= 0 && gateway.Compare(end) <= 0 {
			return "", errors.New("invalid IPv4 allocation range")
		}
	}
	return prefix.String(), nil
}

func validateProviderIPv6(cidrText, gatewayText string) (string, error) {
	if cidrText == "" {
		if gatewayText != "" {
			return "", errors.New("IPv6 gateway requires prefix")
		}
		return "", nil
	}
	prefix, err := netip.ParsePrefix(cidrText)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 64 || prefix != prefix.Masked() {
		return "", errors.New("IPv6 prefix must be canonical /64")
	}
	if gatewayText != "" {
		gateway, err := netip.ParseAddr(gatewayText)
		if err != nil || !gateway.Is6() || gateway.Is4In6() || gateway.IsUnspecified() || gateway.IsMulticast() || !prefix.Contains(gateway) {
			return "", errors.New("invalid IPv6 gateway")
		}
	}
	return prefix.String(), nil
}

func lastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr().As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		addr[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(addr)
}

func catalogNetwork(item networking.Network) catalog.Network {
	return catalog.Network{ID: item.ID, ProjectID: item.ProjectID, ZoneID: item.ZoneID, OfferingID: item.OfferingID, VPCID: item.VPCID, Name: item.Name,
		Topology: item.Topology, IPv4Enabled: item.IPv4Enabled, IPv6Enabled: item.IPv6Enabled, DHCP4Enabled: item.DHCP4Enabled, DHCP6Enabled: item.DHCP6Enabled, RAEnabled: item.RAEnabled,
		IPv4CIDR: item.IPv4CIDR, IPv4Gateway: item.IPv4Gateway, IPv6Prefix: item.IPv6Prefix, IPv6Gateway: item.IPv6Gateway,
		ProviderNetworkID: item.ProviderNetworkID, ExternalProviderNetworkID: item.ExternalProviderNetworkID, SNATIP: item.SNATIP,
		State: item.State, DesiredGeneration: item.Generation, CreatedAt: item.CreatedAt}
}

func (c *Catalog) ListAccounts(ctx context.Context) ([]catalog.Account, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, name, state, created_at FROM latticeve.accounts ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Account, 0)
	for rows.Next() {
		var a catalog.Account
		if err := rows.Scan(&a.ID, &a.Name, &a.State, &a.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateAccount(ctx context.Context, name string) (catalog.Account, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Account{}, err
	}
	var account catalog.Account
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.accounts (id, name) VALUES ($1, $2)
		RETURNING id::text, name, state, created_at`, id, name).Scan(&account.ID, &account.Name, &account.State, &account.CreatedAt)
	if err != nil {
		return catalog.Account{}, mapConflict(err)
	}
	return account, nil
}

func (c *Catalog) CreateProject(ctx context.Context, accountID, name string, quotas map[string]int64) (catalog.Project, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Project{}, err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Project{}, err
	}
	defer tx.Rollback(context.Background())
	var project catalog.Project
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.projects (id, account_id, name)
		SELECT $1, id, $3 FROM latticeve.accounts WHERE id = $2::uuid AND state = 'enabled'
		RETURNING id::text, account_id::text, name, state, created_at`, id, accountID, name).
		Scan(&project.ID, &project.AccountID, &project.Name, &project.State, &project.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Project{}, catalog.ErrNotFound
		}
		return catalog.Project{}, mapConflict(err)
	}
	for resource, limit := range quotas {
		if limit < 0 {
			return catalog.Project{}, fmt.Errorf("quota %q cannot be negative", resource)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id, resource, hard_limit) VALUES ($1, $2, $3)`, id, resource, limit); err != nil {
			return catalog.Project{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Project{}, err
	}
	return project, nil
}

func (c *Catalog) UpdateProject(ctx context.Context, projectID, name string) (catalog.Project, error) {
	if !catalog.ValidUUID(projectID) {
		return catalog.Project{}, catalog.ErrNotFound
	}
	name = strings.TrimSpace(name)
	var project catalog.Project
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.projects
		SET name = $2
		WHERE id = $1::uuid
		RETURNING id::text, account_id::text, name, state, created_at`,
		projectID, name).Scan(&project.ID, &project.AccountID, &project.Name, &project.State, &project.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Project{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Project{}, mapConflict(err)
	}
	return project, nil
}

func (c *Catalog) DeleteProject(ctx context.Context, projectID string) error {
	if !catalog.ValidUUID(projectID) {
		return catalog.ErrNotFound
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var lockedID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id = $1::uuid FOR UPDATE`, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}

	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.virtual_machines WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.k3s_clusters WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.networks WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.network_ports WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.vpcs WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.vpc_peerings WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.load_balancers WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.floating_ips WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.security_groups WHERE project_id = $1::uuid AND name <> 'default'
		UNION ALL
		SELECT 1 FROM latticeve.volumes WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.volume_snapshots WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.vm_snapshots WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.backup_policies WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.backups WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.autoscale_groups WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.instance_groups WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.affinity_groups WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.isos WHERE project_id = $1::uuid AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.port_forwarding_rules WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.vpn_tunnels WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.bgp_peers WHERE project_id = $1::uuid
		UNION ALL
		SELECT 1 FROM latticeve.jobs WHERE project_id = $1::uuid AND status IN ('queued', 'running')
	)`, projectID).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return catalog.ErrConflict
	}

	for _, stmt := range []string{
		`DELETE FROM latticeve.k3s_nodes WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.k3s_node_pools WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.k3s_node_pools WHERE project_id = $1::uuid AND cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE project_id = $1::uuid AND state = 'deleted')`,
		`DELETE FROM latticeve.k3s_clusters WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_snapshots WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.backups WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.volume_snapshots WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.volumes WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_root_disk_intents WHERE vm_id IN (SELECT id FROM latticeve.virtual_machines WHERE project_id = $1::uuid AND state = 'deleted')`,
		`DELETE FROM latticeve.jobs WHERE project_id = $1::uuid`,
		`DELETE FROM latticeve.virtual_machines WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.autoscale_groups WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.isos WHERE project_id = $1::uuid AND state = 'deleted'`,
		`DELETE FROM latticeve.templates WHERE project_id = $1::uuid`,
		`DELETE FROM latticeve.vm_offerings WHERE project_id = $1::uuid`,
		`DELETE FROM latticeve.network_offerings WHERE project_id = $1::uuid`,
		`DELETE FROM latticeve.security_groups WHERE project_id = $1::uuid AND name = 'default'`,
		`DELETE FROM latticeve.projects WHERE id = $1::uuid`,
	} {
		if _, err := tx.Exec(ctx, stmt, projectID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return catalog.ErrConflict
			}
			return err
		}
	}
	return tx.Commit(ctx)
}

func mapConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return catalog.ErrConflict
	}
	return err
}

func (c *Catalog) SetMembership(ctx context.Context, scopeType, scopeID string, actor, member catalog.Principal, role string) (catalog.Member, error) {
	if !validIdentity(actor) || !validIdentity(member) || !catalog.ValidUUID(scopeID) {
		return catalog.Member{}, errors.New("valid actor and member identities are required")
	}
	if actor.Issuer != member.Issuer {
		return catalog.Member{}, errors.New("member issuer must match authenticated administrator issuer")
	}
	if !validRole(scopeType, role) {
		return catalog.Member{}, errors.New("unsupported membership scope or role")
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Member{}, err
	}
	defer tx.Rollback(context.Background())
	var actorID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.principals WHERE issuer=$1 AND subject=$2 AND state='active' FOR SHARE`, actor.Issuer, actor.Subject).Scan(&actorID); errors.Is(err, pgx.ErrNoRows) {
		return catalog.Member{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.Member{}, err
	}
	if err := lockMembershipScope(ctx, tx, scopeType, scopeID); err != nil {
		return catalog.Member{}, err
	}
	if err := requireMembershipAdmin(ctx, tx, actorID, scopeType, scopeID); err != nil {
		return catalog.Member{}, err
	}
	memberID, err := newUUID()
	if err != nil {
		return catalog.Member{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type)
		VALUES ($1, $2, $3, $4) ON CONFLICT (issuer, subject) DO NOTHING`, memberID, member.Issuer, member.Subject, member.Type); err != nil {
		return catalog.Member{}, err
	}
	var principal catalog.Member
	var principalState string
	if err := tx.QueryRow(ctx, `SELECT id::text, issuer, subject, principal_type, state FROM latticeve.principals
		WHERE issuer=$1 AND subject=$2 FOR UPDATE`, member.Issuer, member.Subject).
		Scan(&principal.ID, &principal.Issuer, &principal.Subject, &principal.PrincipalType, &principalState); err != nil {
		return catalog.Member{}, err
	}
	if principal.PrincipalType != member.Type || principalState != "active" {
		return catalog.Member{}, catalog.ErrConflict
	}
	var tag pgconn.CommandTag
	switch scopeType {
	case "account":
		tag, err = tx.Exec(ctx, `INSERT INTO latticeve.account_role_bindings AS current (account_id, principal_id, role)
			VALUES ($1, $2, $3) ON CONFLICT (account_id, principal_id) DO UPDATE SET role=EXCLUDED.role
			WHERE current.role IS DISTINCT FROM EXCLUDED.role`, scopeID, principal.ID, role)
	case "project":
		tag, err = tx.Exec(ctx, `INSERT INTO latticeve.project_role_bindings AS current (project_id, principal_id, role)
			VALUES ($1, $2, $3) ON CONFLICT (project_id, principal_id) DO UPDATE SET role=EXCLUDED.role
			WHERE current.role IS DISTINCT FROM EXCLUDED.role`, scopeID, principal.ID, role)
	}
	if err != nil {
		return catalog.Member{}, err
	}
	principal.Role = role
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.authorization_audit (actor_id, target_id, scope_type, scope_id, action, role)
			VALUES ($1, $2, $3, $4, 'grant', $5)`, actorID, principal.ID, scopeType, scopeID, role); err != nil {
			return catalog.Member{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Member{}, err
	}
	return principal, nil
}

func (c *Catalog) ListMemberships(ctx context.Context, scopeType, scopeID string) ([]catalog.Member, error) {
	if !catalog.ValidUUID(scopeID) || scopeType != "account" && scopeType != "project" {
		return nil, errors.New("valid membership scope and UUID are required")
	}
	var scopeExists bool
	var err error
	if scopeType == "account" {
		err = c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.accounts WHERE id=$1::uuid AND state='enabled')`, scopeID).Scan(&scopeExists)
	} else {
		err = c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects p JOIN latticeve.accounts a ON a.id=p.account_id WHERE p.id=$1::uuid AND p.state='enabled' AND a.state='enabled')`, scopeID).Scan(&scopeExists)
	}
	if err != nil {
		return nil, err
	}
	if !scopeExists {
		return nil, catalog.ErrNotFound
	}
	var query string
	if scopeType == "account" {
		query = `SELECT p.id::text, p.issuer, p.subject, p.principal_type, b.role FROM latticeve.account_role_bindings b
			JOIN latticeve.principals p ON p.id=b.principal_id WHERE b.account_id=$1 AND p.state='active' ORDER BY p.issuer,p.subject`
	} else {
		query = `SELECT p.id::text, p.issuer, p.subject, p.principal_type, b.role FROM latticeve.project_role_bindings b
			JOIN latticeve.principals p ON p.id=b.principal_id WHERE b.project_id=$1 AND p.state='active' ORDER BY p.issuer,p.subject`
	}
	rows, err := c.pool.Query(ctx, query, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Member, 0)
	for rows.Next() {
		var item catalog.Member
		if err := rows.Scan(&item.ID, &item.Issuer, &item.Subject, &item.PrincipalType, &item.Role); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *Catalog) RevokeMembership(ctx context.Context, scopeType, scopeID string, actor catalog.Principal, memberID string) error {
	if !validIdentity(actor) || !catalog.ValidUUID(scopeID) || !catalog.ValidUUID(memberID) {
		return errors.New("valid actor identity and scope/member UUIDs are required")
	}
	if scopeType != "account" && scopeType != "project" {
		return errors.New("unsupported membership scope")
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var actorID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.principals WHERE issuer=$1 AND subject=$2 AND state='active' FOR SHARE`, actor.Issuer, actor.Subject).Scan(&actorID); errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	} else if err != nil {
		return err
	}
	if err := lockMembershipScope(ctx, tx, scopeType, scopeID); err != nil {
		return err
	}
	if err := requireMembershipAdmin(ctx, tx, actorID, scopeType, scopeID); err != nil {
		return err
	}
	var role string
	if scopeType == "account" {
		err = tx.QueryRow(ctx, `DELETE FROM latticeve.account_role_bindings WHERE account_id=$1 AND principal_id=$2 RETURNING role`, scopeID, memberID).Scan(&role)
	} else {
		err = tx.QueryRow(ctx, `DELETE FROM latticeve.project_role_bindings WHERE project_id=$1 AND principal_id=$2 RETURNING role`, scopeID, memberID).Scan(&role)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return tx.Commit(ctx)
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.authorization_audit (actor_id,target_id,scope_type,scope_id,action,role)
		VALUES ($1, $2, $3, $4, 'revoke', $5)`, actorID, memberID, scopeType, scopeID, role); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

func lockMembershipScope(ctx context.Context, tx pgx.Tx, scopeType, scopeID string) error {
	var id string
	var err error
	switch scopeType {
	case "account":
		err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.accounts WHERE id=$1::uuid AND state='enabled' FOR UPDATE`, scopeID).Scan(&id)
	case "project":
		err = tx.QueryRow(ctx, `SELECT p.id::text FROM latticeve.projects p JOIN latticeve.accounts a ON a.id=p.account_id
			WHERE p.id=$1::uuid AND p.state='enabled' AND a.state='enabled' FOR UPDATE OF p,a`, scopeID).Scan(&id)
	default:
		return errors.New("unsupported membership scope")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	return err
}

func requireMembershipAdmin(ctx context.Context, tx pgx.Tx, actorID, scopeType, scopeID string) error {
	var allowed bool
	var err error
	if scopeType == "account" {
		err = tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.system_role_bindings WHERE principal_id=$1 AND role='system_admin'
			UNION ALL SELECT 1 FROM latticeve.account_role_bindings WHERE principal_id=$1 AND account_id=$2 AND role='account_admin'
		)`, actorID, scopeID).Scan(&allowed)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.system_role_bindings WHERE principal_id=$1 AND role='system_admin'
			UNION ALL SELECT 1 FROM latticeve.projects p JOIN latticeve.account_role_bindings b ON b.account_id=p.account_id
				WHERE p.id=$2 AND b.principal_id=$1 AND b.role='account_admin'
			UNION ALL SELECT 1 FROM latticeve.project_role_bindings WHERE project_id=$2 AND principal_id=$1 AND role='project_admin'
		)`, actorID, scopeID).Scan(&allowed)
	}
	if err != nil {
		return err
	}
	if !allowed {
		return catalog.ErrForbidden
	}
	return nil
}

func validIdentity(p catalog.Principal) bool {
	return utf8.ValidString(p.Issuer) && utf8.ValidString(p.Subject) && !strings.ContainsRune(p.Issuer, '\x00') && !strings.ContainsRune(p.Subject, '\x00') &&
		strings.TrimSpace(p.Issuer) != "" && len(p.Issuer) <= 2048 && strings.TrimSpace(p.Subject) != "" && len(p.Subject) <= 512 && (p.Type == "user" || p.Type == "service")
}

func validRole(scopeType, role string) bool {
	if scopeType == "account" {
		return role == "account_admin" || role == "account_reader"
	}
	if scopeType == "project" {
		return role == "project_admin" || role == "project_operator" || role == "project_reader"
	}
	return false
}

func (c *Catalog) ListForPrincipal(ctx context.Context, issuer, subject string) ([]catalog.Project, error) {
	rows, err := c.pool.Query(ctx, `WITH principal AS (
		SELECT id FROM latticeve.principals WHERE issuer = $1 AND subject = $2 AND state = 'active'
	), visible AS (
		SELECT b.project_id FROM latticeve.project_role_bindings b
		JOIN principal p ON p.id = b.principal_id
		WHERE b.role IN ('project_admin', 'project_operator', 'project_reader')
		UNION
		SELECT pr.id FROM latticeve.projects pr
		JOIN latticeve.account_role_bindings b ON b.account_id = pr.account_id
		JOIN principal p ON p.id = b.principal_id
		WHERE b.role IN ('account_admin', 'account_reader')
		UNION
		SELECT pr.id FROM latticeve.projects pr
		JOIN latticeve.system_role_bindings b ON b.role IN ('system_admin', 'system_reader')
		JOIN principal p ON p.id = b.principal_id
	)
	SELECT pr.id::text, pr.account_id::text, pr.name, pr.state, pr.created_at
	FROM latticeve.projects pr JOIN visible v ON v.project_id = pr.id
	ORDER BY pr.account_id, pr.name, pr.id`, issuer, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := make([]catalog.Project, 0)
	for rows.Next() {
		var project catalog.Project
		if err := rows.Scan(&project.ID, &project.AccountID, &project.Name, &project.State, &project.CreatedAt); err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return projects, nil
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate resource ID: %w", err)
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
