package database

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func sanitizeImportError(message string) string {
	message = strings.ReplaceAll(strings.ToValidUTF8(message, "?"), "\x00", "?")
	var b strings.Builder
	for _, r := range message {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 1024 {
		out = out[:1024]
		for !utf8.ValidString(out) && len(out) > 0 {
			out = out[:len(out)-1]
		}
	}
	return out
}

func (c *Catalog) ListPendingTemplateImports(ctx context.Context) ([]catalog.TemplateImport, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, coalesce(project_id::text, ''), format, architecture, k3s_version, source_url, source_sha256, kernel_url, kernel_sha256
		FROM latticeve.templates
		WHERE state = 'preparing' AND source_url <> ''
		ORDER BY updated_at, id LIMIT 16`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.TemplateImport, 0)
	for rows.Next() {
		var item catalog.TemplateImport
		if err := rows.Scan(&item.TemplateID, &item.ProjectID, &item.Format, &item.Architecture, &item.K3sVersion, &item.SourceURL, &item.SourceSHA256, &item.KernelURL, &item.KernelSHA256); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) ListReadyTemplatesWithKernels(ctx context.Context) ([]catalog.TemplateImport, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, coalesce(project_id::text, ''), format, architecture, k3s_version, source_url, source_sha256, kernel_url, kernel_sha256
		FROM latticeve.templates
		WHERE state = 'ready' AND kernel_url <> '' AND kernel_sha256 <> ''
		ORDER BY updated_at, id LIMIT 64`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.TemplateImport, 0)
	for rows.Next() {
		var item catalog.TemplateImport
		if err := rows.Scan(&item.TemplateID, &item.ProjectID, &item.Format, &item.Architecture, &item.K3sVersion, &item.SourceURL, &item.SourceSHA256, &item.KernelURL, &item.KernelSHA256); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) RecordTemplateImportError(ctx context.Context, templateID, sourceURL, sourceSHA256, message string) error {
	if !catalog.ValidUUID(templateID) {
		return catalog.ErrInvalidSpecification
	}
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.templates
		SET state = 'error', import_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND state = 'preparing' AND source_url = $2 AND source_sha256 = $4`,
		templateID, sourceURL, sanitizeImportError(message), sourceSHA256)
	return err
}

func (c *Catalog) SetTemplateImportSource(ctx context.Context, projectID, templateID, sourceURL, sourceSHA256 string) (catalog.Template, error) {
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	if !catalog.ValidUUID(templateID) || sourceURL == "" || len(sourceURL) > 2048 || strings.ContainsRune(sourceURL, '\x00') {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	if sourceSHA256 != "" {
		decoded, err := hex.DecodeString(sourceSHA256)
		if err != nil || len(decoded) != 32 {
			return catalog.Template{}, catalog.ErrInvalidSpecification
		}
	}
	if projectID != "" && !catalog.ValidUUID(projectID) {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	var projectArg any
	if projectID != "" {
		projectArg = projectID
	}
	item, err := scanTemplate(c.pool.QueryRow(ctx, `UPDATE latticeve.templates
		SET source_url = $3, source_sha256 = $4, import_error = '',
			state = 'preparing', raw_size_bytes = NULL, raw_sha256 = NULL, updated_at = clock_timestamp()
		WHERE id = $1
			AND (($2::uuid IS NULL AND project_id IS NULL) OR project_id = $2::uuid)
			AND state IN ('preparing', 'error')
		RETURNING `+templateColumns,
		templateID, projectArg, sourceURL, sourceSHA256))
	if errors.Is(err, pgx.ErrNoRows) {
		var state string
		lookupErr := c.pool.QueryRow(ctx, `SELECT state FROM latticeve.templates
			WHERE id = $1 AND (($2::uuid IS NULL AND project_id IS NULL) OR project_id = $2::uuid)`,
			templateID, projectArg).Scan(&state)
		if errors.Is(lookupErr, pgx.ErrNoRows) {
			return catalog.Template{}, catalog.ErrNotFound
		}
		if lookupErr != nil {
			return catalog.Template{}, lookupErr
		}
		return catalog.Template{}, catalog.ErrConflict
	}
	if err != nil {
		return catalog.Template{}, err
	}
	return item, nil
}
