package database

import (
	"context"
	"crypto/sha256"

	"github.com/latticeve/latticeve/internal/catalog"
)

// RecordVerifiedRawTemplate is an internal transition for a trusted importer
// that has already verified the stored artifact. It does not inspect image bytes.
func (c *Catalog) RecordVerifiedRawTemplate(ctx context.Context, templateID string, sizeBytes int64, digest [sha256.Size]byte) error {
	if !catalog.ValidUUID(templateID) || sizeBytes <= 0 || sizeBytes%512 != 0 {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.templates
		SET raw_size_bytes=$2,raw_sha256=$3,state='ready',updated_at=clock_timestamp()
		WHERE id=$1 AND ((state='preparing' AND raw_size_bytes IS NULL AND raw_sha256 IS NULL)
			OR (state='ready' AND raw_size_bytes=$2 AND raw_sha256=$3))`, templateID, sizeBytes, digest[:])
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrInvalidState
	}
	return nil
}
