package database

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schemaVersion = 70

// Migrate initializes only LatticeVE's namespace and serializes competing
// migrations. Existing or unknown schema versions are never overwritten.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrateTo(ctx, pool, schemaVersion)
}

func migrateTo(ctx context.Context, pool *pgxpool.Pool, targetVersion int) error {
	if targetVersion < 1 || targetVersion > schemaVersion {
		return fmt.Errorf("invalid migration target version %d", targetVersion)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err = conn.Exec(ctx, "SELECT pg_advisory_lock(786193475201)"); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock(786193475201)")
	}()

	initTx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer initTx.Rollback(context.Background())
	if _, err = initTx.Exec(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
		return err
	}
	var exists bool
	if err = initTx.QueryRow(ctx, "SELECT to_regnamespace('latticeve') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err = initTx.Exec(ctx, "CREATE SCHEMA latticeve"); err != nil {
			return err
		}
		if _, err = initTx.Exec(ctx, `CREATE TABLE latticeve.schema_version (
			singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
			version integer NOT NULL CHECK (version > 0)
		)`); err != nil {
			return err
		}
		if _, err = initTx.Exec(ctx, "INSERT INTO latticeve.schema_version (singleton, version) VALUES (true, 1)"); err != nil {
			return err
		}
	}
	var version int
	err = initTx.QueryRow(ctx, "SELECT version FROM latticeve.schema_version WHERE singleton = true").Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("existing LatticeVE schema has no version; refusing adoption")
	} else if err != nil {
		return err
	} else if version > schemaVersion {
		return fmt.Errorf("unsupported LatticeVE schema version %d", version)
	}
	if err = initTx.Commit(ctx); err != nil {
		return err
	}
	for version < targetVersion {
		if err := func() error {
			tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
			if err != nil {
				return err
			}
			defer tx.Rollback(context.Background())
			if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
				return err
			}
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
		case 21:
			if _, err = tx.Exec(ctx, firecrackerK3sSchemaV22); err != nil {
				return fmt.Errorf("apply schema version 22: %w", err)
			}
			version = 22
		case 22:
			if _, err = tx.Exec(ctx, k3sCNISchemaV23); err != nil {
				return fmt.Errorf("apply schema version 23: %w", err)
			}
			version = 23
		case 23:
			if _, err = tx.Exec(ctx, hardMultiTenancySchemaV24); err != nil {
				return fmt.Errorf("apply schema version 24: %w", err)
			}
			version = 24
		case 24:
			if _, err = tx.Exec(ctx, vpcSchemaV25); err != nil {
				return fmt.Errorf("apply schema version 25: %w", err)
			}
			version = 25
		case 25:
			if _, err = tx.Exec(ctx, paritySchemaV26); err != nil {
				return fmt.Errorf("apply schema version 26: %w", err)
			}
			version = 26
		case 26:
			if _, err = tx.Exec(ctx, ssoSchemaV27); err != nil {
				return fmt.Errorf("apply schema version 27: %w", err)
			}
			version = 27
		case 27:
			if _, err = tx.Exec(ctx, localAccessSchemaV28); err != nil {
				return fmt.Errorf("apply schema version 28: %w", err)
			}
			version = 28
		case 28:
			if _, err = tx.Exec(ctx, opsSchemaV29); err != nil {
				return fmt.Errorf("apply schema version 29: %w", err)
			}
			version = 29
		case 29:
			if _, err = tx.Exec(ctx, storageSchemaV30); err != nil {
				return fmt.Errorf("apply schema version 30: %w", err)
			}
			version = 30
		case 30:
			if _, err = tx.Exec(ctx, computeGroupsSchemaV31); err != nil {
				return fmt.Errorf("apply schema version 31: %w", err)
			}
			version = 31
		case 31:
			if _, err = tx.Exec(ctx, advancedNetSchemaV32); err != nil {
				return fmt.Errorf("apply schema version 32: %w", err)
			}
			version = 32
		case 32:
			if _, err = tx.Exec(ctx, defaultVMOfferingsSchemaV33); err != nil {
				return fmt.Errorf("apply schema version 33: %w", err)
			}
			version = 33
		case 33:
			if _, err = tx.Exec(ctx, storageAutoscaleSchemaV34); err != nil {
				return fmt.Errorf("apply schema version 34: %w", err)
			}
			version = 34
		case 34:
			if _, err = tx.Exec(ctx, defaultNetworkOfferingsSchemaV35); err != nil {
				return fmt.Errorf("apply schema version 35: %w", err)
			}
			version = 35
		case 35:
			if _, err = tx.Exec(ctx, storageBackendConfigSchemaV36); err != nil {
				return fmt.Errorf("apply schema version 36: %w", err)
			}
			version = 36
		case 36:
			if _, err = tx.Exec(ctx, storagePoolSecretSchemaV37); err != nil {
				return fmt.Errorf("apply schema version 37: %w", err)
			}
			version = 37
		case 37:
			if _, err = tx.Exec(ctx, k3sAutoUpgradeSchemaV38); err != nil {
				return fmt.Errorf("apply schema version 38: %w", err)
			}
			version = 38
		case 38:
			if _, err = tx.Exec(ctx, smtpSettingsSchemaV39); err != nil {
				return fmt.Errorf("apply schema version 39: %w", err)
			}
			version = 39
		case 39:
			if _, err = tx.Exec(ctx, k3sDegradedSchemaV40); err != nil {
				return fmt.Errorf("apply schema version 40: %w", err)
			}
			version = 40
		case 40:
			if _, err = tx.Exec(ctx, storageAndImportSchemaV41); err != nil {
				return fmt.Errorf("apply schema version 41: %w", err)
			}
			version = 41
		case 41:
			if _, err = tx.Exec(ctx, k3sImageCatalogSchemaV42); err != nil {
				return fmt.Errorf("apply schema version 42: %w", err)
			}
			version = 42
		case 42:
			if _, err = tx.Exec(ctx, ovnDHCPReconcileSchemaV43); err != nil {
				return fmt.Errorf("apply schema version 43: %w", err)
			}
			version = 43
		case 43:
			if _, err = tx.Exec(ctx, k3sDay2SchemaV44); err != nil {
				return fmt.Errorf("apply schema version 44: %w", err)
			}
			version = 44
		case 44:
			if _, err = tx.Exec(ctx, vmStorageMaturitySchemaV45); err != nil {
				return fmt.Errorf("apply schema version 45: %w", err)
			}
			version = 45
		case 45:
			if _, err = tx.Exec(ctx, observabilitySchemaV46); err != nil {
				return fmt.Errorf("apply schema version 46: %w", err)
			}
			version = 46
		case 46:
			if _, err = tx.Exec(ctx, hostMetricsSchemaV47); err != nil {
				return fmt.Errorf("apply schema version 47: %w", err)
			}
			version = 47
		case 47:
			if _, err = tx.Exec(ctx, hardeningSchemaV48); err != nil {
				return fmt.Errorf("apply schema version 48: %w", err)
			}
			version = 48
		case 48:
			if _, err = tx.Exec(ctx, hardeningSchemaV49); err != nil {
				return fmt.Errorf("apply schema version 49: %w", err)
			}
			version = 49
		case 49:
			if _, err = tx.Exec(ctx, hardeningSchemaV50); err != nil {
				return fmt.Errorf("apply schema version 50: %w", err)
			}
			version = 50
		case 50:
			if _, err = tx.Exec(ctx, hardeningSchemaV51); err != nil {
				return fmt.Errorf("apply schema version 51: %w", err)
			}
			version = 51
		case 51:
			if _, err = tx.Exec(ctx, hardeningSchemaV52); err != nil {
				return fmt.Errorf("apply schema version 52: %w", err)
			}
			version = 52
		case 52:
			if _, err = tx.Exec(ctx, localUsersSchemaV53); err != nil {
				return fmt.Errorf("apply schema version 53: %w", err)
			}
			version = 53
		case 53:
			if _, err = tx.Exec(ctx, defaultSGRulesSchemaV54); err != nil {
				return fmt.Errorf("apply schema version 54: %w", err)
			}
			version = 54
		case 54:
			if _, err = tx.Exec(ctx, securityGroupBackfillSchemaV55); err != nil {
				return fmt.Errorf("apply schema version 55: %w", err)
			}
			version = 55
		case 55:
			if _, err = tx.Exec(ctx, managedSGRulesSchemaV56); err != nil {
				return fmt.Errorf("apply schema version 56: %w", err)
			}
			version = 56
		case 56:
			if _, err = tx.Exec(ctx, multiarchSchemaV57); err != nil {
				return fmt.Errorf("apply schema version 57: %w", err)
			}
			version = 57
		case 57:
			if _, err = tx.Exec(ctx, isoBootAndRootDiskSchemaV58); err != nil {
				return fmt.Errorf("apply schema version 58: %w", err)
			}
			version = 58
		case 58:
			if _, err = tx.Exec(ctx, networkDirectConfigSchemaV59); err != nil {
				return fmt.Errorf("apply schema version 59: %w", err)
			}
			version = 59
		case 59:
			if _, err = tx.Exec(ctx, vmComputeParitySchemaV60); err != nil {
				return fmt.Errorf("apply schema version 60: %w", err)
			}
			version = 60
		case 60:
			if _, err = tx.Exec(ctx, nicIndexSchemaV61); err != nil {
				return fmt.Errorf("apply schema version 61: %w", err)
			}
			version = 61
		case 61:
			if _, err = tx.Exec(ctx, vpcDNSSchemaV62); err != nil {
				return fmt.Errorf("apply schema version 62: %w", err)
			}
			version = 62
		case 62:
			if _, err = tx.Exec(ctx, pciPassthroughSchemaV63); err != nil {
				return fmt.Errorf("apply schema version 63: %w", err)
			}
			version = 63
		case 63:
			if _, err = tx.Exec(ctx, k3sNodeReplaceSchemaV64); err != nil {
				return fmt.Errorf("apply schema version 64: %w", err)
			}
			version = 64
		case 64:
			if _, err = tx.Exec(ctx, k3sNodePoolsSchemaV65); err != nil {
				return fmt.Errorf("apply schema version 65: %w", err)
			}
			version = 65
		case 65:
			if _, err = tx.Exec(ctx, backupTargetsSchemaV66); err != nil {
				return fmt.Errorf("apply schema version 66: %w", err)
			}
			version = 66
		case 66:
			if _, err = tx.Exec(ctx, backupsSchemaV67); err != nil {
				return fmt.Errorf("apply schema version 67: %w", err)
			}
			version = 67
		case 67:
			if _, err = tx.Exec(ctx, vmCloneSchemaV68); err != nil {
				return fmt.Errorf("apply schema version 68: %w", err)
			}
			version = 68
		case 68:
			if _, err = tx.Exec(ctx, apiIdempotencySchemaV69); err != nil {
				return fmt.Errorf("apply schema version 69: %w", err)
			}
			version = 69
		case 69:
			if _, err = tx.Exec(ctx, k3sNodeHealthSchemaV70); err != nil {
				return fmt.Errorf("apply schema version 70: %w", err)
			}
			version = 70
		default:
			return fmt.Errorf("no migration path from LatticeVE schema version %d", version)
		}
		if _, err = tx.Exec(ctx, "UPDATE latticeve.schema_version SET version = $1 WHERE singleton = true", version); err != nil {
			return err
		}
		return tx.Commit(ctx)
		}(); err != nil {
			return err
		}
	}
	return nil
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
