package database

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schemaVersion = 21

// Migrate initializes only LatticeVE's namespace and serializes competing
// migrations. Existing or unknown schema versions are never overwritten.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(786193475201)"); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT to_regnamespace('latticeve') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err = tx.Exec(ctx, "CREATE SCHEMA latticeve"); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `CREATE TABLE latticeve.schema_version (
			singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
			version integer NOT NULL CHECK (version > 0)
		)`); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO latticeve.schema_version (singleton, version) VALUES (true, 1)"); err != nil {
			return err
		}
	}
	var version int
	err = tx.QueryRow(ctx, "SELECT version FROM latticeve.schema_version WHERE singleton = true").Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("existing LatticeVE schema has no version; refusing adoption")
	} else if err != nil {
		return err
	} else if version > schemaVersion {
		return fmt.Errorf("unsupported LatticeVE schema version %d", version)
	}
	for version < schemaVersion {
		switch version {
		case 1:
			if _, err = tx.Exec(ctx, infrastructureSchemaV2); err != nil {
				return fmt.Errorf("apply schema version 2: %w", err)
			}
			version = 2
		case 2:
			if _, err = tx.Exec(ctx, jobsSchemaV3); err != nil {
				return fmt.Errorf("apply schema version 3: %w", err)
			}
			version = 3
		case 3:
			if _, err = tx.Exec(ctx, authorizationSchemaV4); err != nil {
				return fmt.Errorf("apply schema version 4: %w", err)
			}
			version = 4
		case 4:
			if _, err = tx.Exec(ctx, networkingSchemaV5); err != nil {
				return fmt.Errorf("apply schema version 5: %w", err)
			}
			version = 5
		case 5:
			if _, err = tx.Exec(ctx, authorizationAuditSchemaV6); err != nil {
				return fmt.Errorf("apply schema version 6: %w", err)
			}
			version = 6
		case 6:
			if _, err = tx.Exec(ctx, vmSchemaV7); err != nil {
				return fmt.Errorf("apply schema version 7: %w", err)
			}
			version = 7
		case 7:
			if _, err = tx.Exec(ctx, hostEnrollmentSchemaV8); err != nil {
				return fmt.Errorf("apply schema version 8: %w", err)
			}
			version = 8
		case 8:
			if _, err = tx.Exec(ctx, hostCapabilitiesSchemaV9); err != nil {
				return fmt.Errorf("apply schema version 9: %w", err)
			}
			version = 9
		case 9:
			if _, err = tx.Exec(ctx, installationIdentitySchemaV10); err != nil {
				return fmt.Errorf("apply schema version 10: %w", err)
			}
			clusterID, idErr := newUUID()
			if idErr != nil {
				return idErr
			}
			if _, err = tx.Exec(ctx, `INSERT INTO latticeve.installation_identity (singleton, cluster_id) VALUES (true, $1)`, clusterID); err != nil {
				return err
			}
			version = 10
		case 10:
			if _, err = tx.Exec(ctx, hostCapacitySchemaV11); err != nil {
				return fmt.Errorf("apply schema version 11: %w", err)
			}
			version = 11
		case 11:
			if _, err = tx.Exec(ctx, `ALTER TABLE latticeve.jobs ADD COLUMN vm_generation bigint CHECK (vm_generation > 0)`); err != nil {
				return fmt.Errorf("apply schema version 12: %w", err)
			}
			version = 12
		case 12:
			if _, err = tx.Exec(ctx, vmDiskIntentSchemaV13); err != nil {
				return fmt.Errorf("apply schema version 13: %w", err)
			}
			version = 13
		case 13:
			if _, err = tx.Exec(ctx, rawTemplateSchemaV14); err != nil {
				return fmt.Errorf("apply schema version 14: %w", err)
			}
			version = 14
		case 14:
			if _, err = tx.Exec(ctx, vmExecutionSchemaV15); err != nil {
				return fmt.Errorf("apply schema version 15: %w", err)
			}
			version = 15
		case 15:
			if _, err = tx.Exec(ctx, authSessionsSchemaV16); err != nil {
				return fmt.Errorf("apply schema version 16: %w", err)
			}
			version = 16
		case 16:
			if _, err = tx.Exec(ctx, ovnNetworkingSchemaV17); err != nil {
				return fmt.Errorf("apply schema version 17: %w", err)
			}
			version = 17
		case 17:
			if _, err = tx.Exec(ctx, controlPlaneOpsSchemaV18); err != nil {
				return fmt.Errorf("apply schema version 18: %w", err)
			}
			version = 18
		case 18:
			if _, err = tx.Exec(ctx, k3sLifecycleSchemaV19); err != nil {
				return fmt.Errorf("apply schema version 19: %w", err)
			}
			version = 19
		case 19:
			if _, err = tx.Exec(ctx, vmBootstrapSchemaV20); err != nil {
				return fmt.Errorf("apply schema version 20: %w", err)
			}
			version = 20
		case 20:
			if _, err = tx.Exec(ctx, sharedStorageSchemaV21); err != nil {
				return fmt.Errorf("apply schema version 21: %w", err)
			}
			version = 21
		default:
			return fmt.Errorf("no migration path from LatticeVE schema version %d", version)
		}
		if _, err = tx.Exec(ctx, "UPDATE latticeve.schema_version SET version = $1 WHERE singleton = true", version); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func Ready(ctx context.Context, pool *pgxpool.Pool) error {
	var version int
	if err := pool.QueryRow(ctx, "SELECT version FROM latticeve.schema_version WHERE singleton = true").Scan(&version); err != nil {
		return err
	}
	if version != schemaVersion {
		return fmt.Errorf("unsupported LatticeVE schema version %d", version)
	}
	return nil
}
