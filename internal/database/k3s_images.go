package database

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/templates"
)

func validateOfficialK3sTemplateSpec(spec catalog.OfficialK3sTemplateSpec) (catalog.OfficialK3sTemplateSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	spec.ImageRef = strings.TrimSpace(spec.ImageRef)
	spec.OSType = strings.TrimSpace(spec.OSType)
	spec.Format = strings.TrimSpace(spec.Format)
	spec.Architecture = strings.TrimSpace(spec.Architecture)
	if spec.Architecture == "" {
		spec.Architecture = "amd64"
	}
	spec.SourceURL = strings.TrimSpace(spec.SourceURL)
	spec.SourceSHA256 = strings.ToLower(strings.TrimSpace(spec.SourceSHA256))
	spec.K3sVersion = strings.TrimSpace(spec.K3sVersion)
	spec.KernelVersion = strings.TrimSpace(spec.KernelVersion)
	spec.KernelURL = strings.TrimSpace(spec.KernelURL)
	spec.KernelSHA256 = strings.ToLower(strings.TrimSpace(spec.KernelSHA256))
	spec.CiliumVersion = strings.TrimSpace(spec.CiliumVersion)

	if spec.Name == "" || len([]rune(spec.Name)) > 128 || strings.ContainsRune(spec.Name, '\x00') ||
		spec.ImageRef == "" || len(spec.ImageRef) > 2048 || strings.ContainsRune(spec.ImageRef, '\x00') ||
		spec.OSType == "" || len([]rune(spec.OSType)) > 128 || strings.ContainsRune(spec.OSType, '\x00') ||
		spec.Format != "firecracker_ext4" ||
		(spec.Architecture != "amd64" && spec.Architecture != "arm64") ||
		spec.MinimumCPUs <= 0 || spec.MinimumMemoryBytes <= 0 ||
		!k3s.ValidK3sVersion(spec.K3sVersion) ||
		spec.KernelVersion == "" || len(spec.KernelVersion) > 128 || strings.ContainsAny(spec.KernelVersion, " \t\r\n\x00") ||
		spec.CiliumVersion != "" && (len(spec.CiliumVersion) > 64 || strings.ContainsAny(spec.CiliumVersion, " \t\r\n\x00")) {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	if _, err := templates.ValidateSourceURL(spec.SourceURL); err != nil {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	sourceSHA, ok := templates.ValidSourceSHA256(spec.SourceSHA256)
	if !ok || sourceSHA == "" {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	spec.SourceSHA256 = sourceSHA
	if _, err := templates.ValidateSourceURL(spec.KernelURL); err != nil {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	kernelSHA, err := hex.DecodeString(spec.KernelSHA256)
	if err != nil || len(kernelSHA) != 32 {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	if !utf8.ValidString(spec.Name) || !utf8.ValidString(spec.OSType) {
		return catalog.OfficialK3sTemplateSpec{}, catalog.ErrInvalidSpecification
	}
	return spec, nil
}

// UpsertOfficialK3sTemplate creates or updates a controller-managed global
// Firecracker K3s template. Existing verified content is preserved when the
// source artifact is unchanged.
func (c *Catalog) UpsertOfficialK3sTemplate(ctx context.Context, spec catalog.OfficialK3sTemplateSpec) (catalog.Template, error) {
	spec, err := validateOfficialK3sTemplateSpec(spec)
	if err != nil {
		return catalog.Template{}, err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Template{}, err
	}
	defer tx.Rollback(context.Background())

	existing, err := scanTemplate(tx.QueryRow(ctx, `SELECT `+templateColumns+`
		FROM latticeve.templates
		WHERE project_id IS NULL
			AND (name = $1 OR (official_k3s = true AND k3s_version = $2 AND format = $3 AND architecture = $4))
		FOR UPDATE`, spec.Name, spec.K3sVersion, spec.Format, spec.Architecture))
	if errors.Is(err, pgx.ErrNoRows) {
		id, idErr := newUUID()
		if idErr != nil {
			return catalog.Template{}, idErr
		}
		item, insertErr := scanTemplate(tx.QueryRow(ctx, `INSERT INTO latticeve.templates
			(id, project_id, name, image_ref, os_type, format, architecture, minimum_cpus, minimum_memory_bytes, state,
				source_url, source_sha256, official_k3s, k3s_version, kernel_version, kernel_url, kernel_sha256, cilium_version)
			VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8, 'preparing', $9, $10, true, $11, $12, $13, $14, $15)
			RETURNING `+templateColumns,
			id, spec.Name, spec.ImageRef, spec.OSType, spec.Format, spec.Architecture, spec.MinimumCPUs, spec.MinimumMemoryBytes,
			spec.SourceURL, spec.SourceSHA256, spec.K3sVersion, spec.KernelVersion, spec.KernelURL, spec.KernelSHA256, spec.CiliumVersion))
		if insertErr != nil {
			return catalog.Template{}, mapConflict(insertErr)
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Template{}, err
		}
		return item, nil
	}
	if err != nil {
		return catalog.Template{}, err
	}
	if !existing.OfficialK3s || existing.Name != spec.Name || existing.Architecture != spec.Architecture {
		return catalog.Template{}, catalog.ErrConflict
	}

	metadataChanged := existing.OSType != spec.OSType ||
		existing.MinimumCPUs != spec.MinimumCPUs ||
		existing.MinimumMemoryBytes != spec.MinimumMemoryBytes ||
		existing.KernelVersion != spec.KernelVersion ||
		existing.KernelURL != spec.KernelURL ||
		existing.KernelSHA256 != spec.KernelSHA256 ||
		existing.CiliumVersion != spec.CiliumVersion
	sourceChanged := existing.ImageRef != spec.ImageRef ||
		existing.SourceURL != spec.SourceURL ||
		existing.SourceSHA256 != spec.SourceSHA256
	retryError := existing.State == "error"
	if !metadataChanged && !sourceChanged && !retryError {
		return existing, nil
	}

	var item catalog.Template
	if sourceChanged || retryError {
		item, err = scanTemplate(tx.QueryRow(ctx, `UPDATE latticeve.templates
			SET image_ref = $2, os_type = $3, format = $4, minimum_cpus = $5, minimum_memory_bytes = $6,
				source_url = $7, source_sha256 = $8, import_error = '',
				official_k3s = true, k3s_version = $9, kernel_version = $10, kernel_url = $11,
				kernel_sha256 = $12, cilium_version = $13,
				state = 'preparing', raw_size_bytes = NULL, raw_sha256 = NULL, updated_at = clock_timestamp()
			WHERE id = $1
			RETURNING `+templateColumns,
			existing.ID, spec.ImageRef, spec.OSType, spec.Format, spec.MinimumCPUs, spec.MinimumMemoryBytes,
			spec.SourceURL, spec.SourceSHA256, spec.K3sVersion, spec.KernelVersion, spec.KernelURL, spec.KernelSHA256, spec.CiliumVersion))
	} else {
		item, err = scanTemplate(tx.QueryRow(ctx, `UPDATE latticeve.templates
			SET os_type = $2, minimum_cpus = $3, minimum_memory_bytes = $4,
				kernel_version = $5, kernel_url = $6, kernel_sha256 = $7, cilium_version = $8,
				updated_at = clock_timestamp()
			WHERE id = $1
			RETURNING `+templateColumns,
			existing.ID, spec.OSType, spec.MinimumCPUs, spec.MinimumMemoryBytes,
			spec.KernelVersion, spec.KernelURL, spec.KernelSHA256, spec.CiliumVersion))
	}
	if err != nil {
		return catalog.Template{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Template{}, err
	}
	return item, nil
}

func resolveOfficialK3sTemplateRow(ctx context.Context, q queryRower, version, format, architecture string) (catalog.Template, error) {
	if strings.TrimSpace(architecture) == "" {
		architecture = "amd64"
	}
	return scanTemplate(q.QueryRow(ctx, `SELECT `+templateColumns+`
		FROM latticeve.templates
		WHERE project_id IS NULL AND official_k3s = true AND state = 'ready'
			AND k3s_version = $1 AND format = $2 AND architecture = $3
		ORDER BY updated_at DESC, id
		LIMIT 1 FOR SHARE`, version, format, architecture))
}

func loadK3sTemplateForUpgradeTx(ctx context.Context, tx pgx.Tx, projectID, templateID string) (catalog.Template, error) {
	item, err := scanTemplate(tx.QueryRow(ctx, `SELECT `+templateColumns+`
		FROM latticeve.templates
		WHERE id = $1 AND state = 'ready' AND (project_id IS NULL OR project_id = $2::uuid)
		FOR SHARE`, templateID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Template{}, fmt.Errorf("%w: template %s not found or not in ready state", catalog.ErrNotFound, templateID)
	}
	return item, err
}

func resolveK3sUpgradeTemplateTx(ctx context.Context, tx pgx.Tx, projectID, clusterID, version, explicitTemplateID string) (catalog.Template, error) {
	var runtime, clusterArch, currentTemplateID, cpOfferingID, workerOfferingID string
	if err := tx.QueryRow(ctx, `SELECT runtime, architecture, template_id::text, control_plane_offering_id::text, worker_offering_id::text
		FROM latticeve.k3s_clusters WHERE id = $1 AND project_id = $2`, clusterID, projectID).
		Scan(&runtime, &clusterArch, &currentTemplateID, &cpOfferingID, &workerOfferingID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Template{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
		}
		return catalog.Template{}, err
	}
	var tpl catalog.Template
	var err error
	if explicitTemplateID != "" {
		tpl, err = loadK3sTemplateForUpgradeTx(ctx, tx, projectID, explicitTemplateID)
		if err != nil {
			return catalog.Template{}, err
		}
	} else {
		var official bool
		var format string
		err = tx.QueryRow(ctx, `SELECT official_k3s, format FROM latticeve.templates WHERE id = $1`, currentTemplateID).Scan(&official, &format)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Template{}, fmt.Errorf("%w: cluster's current template is missing; specify an explicit template_id", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.Template{}, err
		}
		if !official {
			if runtime == "libvirt" {
				tpl, err = loadK3sTemplateForUpgradeTx(ctx, tx, projectID, currentTemplateID)
				if err != nil {
					return catalog.Template{}, err
				}
			} else {
				return catalog.Template{}, fmt.Errorf("%w: cluster uses a custom Firecracker template; specify template_id for K3s %s", catalog.ErrK3sImageUnavailable, version)
			}
		} else {
			tpl, err = resolveOfficialK3sTemplateRow(ctx, tx, version, format, clusterArch)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.Template{}, fmt.Errorf("%w: no ready official K3s image found for version %s (%s, %s); import it from the K3s catalog first", catalog.ErrK3sImageUnavailable, version, clusterArch, format)
			}
			if err != nil {
				return catalog.Template{}, err
			}
		}
	}
	if tpl.OfficialK3s && tpl.K3sVersion != "" && tpl.K3sVersion != version {
		return catalog.Template{}, fmt.Errorf("%w: template %q is built for K3s %s, not %s", catalog.ErrTemplateVersionMismatch, tpl.Name, tpl.K3sVersion, version)
	}
	if (runtime == "firecracker" && tpl.Format != "firecracker_ext4") || (runtime == "libvirt" && tpl.Format != "raw") {
		return catalog.Template{}, fmt.Errorf("%w: template format %q is incompatible with cluster runtime %q", catalog.ErrOfferingUnavailable, tpl.Format, runtime)
	}
	if clusterArch != "" && tpl.Architecture != "" && tpl.Architecture != clusterArch {
		return catalog.Template{}, fmt.Errorf("%w: template architecture %q does not match cluster architecture %q", catalog.ErrOfferingUnavailable, tpl.Architecture, clusterArch)
	}
	if err := ensureTemplateOfferingCompatibilityTx(ctx, tx, projectID, cpOfferingID, workerOfferingID, tpl); err != nil {
		return catalog.Template{}, err
	}
	return tpl, nil
}

func advanceK3sNodePoolsForUpgradeTx(ctx context.Context, tx pgx.Tx, projectID, clusterID, version, runtime, clusterArch, targetTemplateID string) error {
	rows, err := tx.Query(ctx, `SELECT id::text, architecture, coalesce(template_id::text, ''), offering_id::text
		FROM latticeve.k3s_node_pools
		WHERE cluster_id = $1::uuid AND state NOT IN ('deleted', 'deleting')`, clusterID)
	if err != nil {
		return err
	}
	type poolUpgrade struct {
		id, arch, templateID, offeringID string
	}
	var pools []poolUpgrade
	for rows.Next() {
		var p poolUpgrade
		if err := rows.Scan(&p.id, &p.arch, &p.templateID, &p.offeringID); err != nil {
			rows.Close()
			return err
		}
		pools = append(pools, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	wantFormat := "raw"
	if runtime == "firecracker" {
		wantFormat = "firecracker_ext4"
	}
	targetTemplate, err := loadK3sTemplateForUpgradeTx(ctx, tx, projectID, targetTemplateID)
	if err != nil {
		return err
	}
	for _, p := range pools {
		var tpl catalog.Template
		updatePoolTemplate := false
		if p.templateID != "" {
			current, err := loadK3sTemplateForUpgradeTx(ctx, tx, projectID, p.templateID)
			if err != nil {
				return fmt.Errorf("node pool %s template: %w", p.id, err)
			}
			if current.OfficialK3s {
				resolved, err := resolveOfficialK3sTemplateRow(ctx, tx, version, wantFormat, p.arch)
				if errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("%w: no ready official K3s image found for node pool %s (%s, %s) at version %s", catalog.ErrK3sImageUnavailable, p.id, p.arch, wantFormat, version)
				}
				if err != nil {
					return err
				}
				tpl = resolved
				updatePoolTemplate = true
			} else {
				if runtime == "firecracker" {
					return fmt.Errorf("%w: node pool %s uses a custom Firecracker template; replace it with a K3s %s image before upgrading", catalog.ErrK3sImageUnavailable, p.id, version)
				}
				tpl = current
			}
		} else if runtime == "firecracker" && p.arch != "" && p.arch != clusterArch {
			resolved, err := resolveOfficialK3sTemplateRow(ctx, tx, version, wantFormat, p.arch)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: no ready official K3s image found for node pool %s (%s, %s) at version %s", catalog.ErrK3sImageUnavailable, p.id, p.arch, wantFormat, version)
			}
			if err != nil {
				return err
			}
			tpl = resolved
		} else {
			tpl = targetTemplate
		}
		if (runtime == "firecracker" && tpl.Format != "firecracker_ext4") || (runtime == "libvirt" && tpl.Format != "raw") {
			return fmt.Errorf("%w: node pool %s template format %q is incompatible with runtime %q", catalog.ErrOfferingUnavailable, p.id, tpl.Format, runtime)
		}
		if p.arch != "" && tpl.Architecture != "" && p.arch != tpl.Architecture {
			return fmt.Errorf("%w: node pool %s architecture %q does not match template architecture %q", catalog.ErrOfferingUnavailable, p.id, p.arch, tpl.Architecture)
		}
		var cpus int
		var mem, disk int64
		if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings
			WHERE id = $1 AND state = 'enabled' AND (project_id IS NULL OR project_id = $2::uuid) FOR SHARE`, p.offeringID, projectID).
			Scan(&cpus, &mem, &disk); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: node pool %s offering not found or disabled", catalog.ErrNotFound, p.id)
		} else if err != nil {
			return err
		}
		if cpus < tpl.MinimumCPUs || mem < tpl.MinimumMemoryBytes {
			return fmt.Errorf("%w: node pool %s offering is too small for template %q", catalog.ErrOfferingUnavailable, p.id, tpl.Name)
		}
		if disk <= 0 || disk%512 != 0 || (tpl.RawSizeBytes > 0 && disk < tpl.RawSizeBytes) {
			return fmt.Errorf("%w: node pool %s offering root disk is incompatible with template %q", catalog.ErrOfferingUnavailable, p.id, tpl.Name)
		}
		if updatePoolTemplate {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_node_pools SET template_id = $2, updated_at = clock_timestamp() WHERE id = $1::uuid`, p.id, tpl.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureTemplateOfferingCompatibilityTx(ctx context.Context, tx pgx.Tx, projectID, cpOfferingID, workerOfferingID string, tpl catalog.Template) error {
	for _, item := range []struct {
		label string
		id    string
	}{
		{"control-plane instance type", cpOfferingID},
		{"worker instance type", workerOfferingID},
	} {
		var cpus int
		var mem int64
		err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes FROM latticeve.vm_offerings
			WHERE id = $1 AND state = 'enabled' AND (project_id IS NULL OR project_id = $2::uuid) FOR SHARE`,
			item.id, projectID).Scan(&cpus, &mem)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s not found or disabled", catalog.ErrNotFound, item.label)
		}
		if err != nil {
			return err
		}
		if cpus < tpl.MinimumCPUs {
			return fmt.Errorf("%w: %s provides %d vCPU(s), but template %q requires at least %d", catalog.ErrOfferingUnavailable, item.label, cpus, tpl.Name, tpl.MinimumCPUs)
		}
		if mem < tpl.MinimumMemoryBytes {
			return fmt.Errorf("%w: %s provides %s memory, but template %q requires at least %s", catalog.ErrOfferingUnavailable, item.label, formatHumanBytes(mem), tpl.Name, formatHumanBytes(tpl.MinimumMemoryBytes))
		}
	}
	return nil
}
