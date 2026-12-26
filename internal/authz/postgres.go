package authz

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Permission string

const (
	View    Permission = "view"
	Operate Permission = "operate"
	Admin   Permission = "admin"
)

type Authorizer struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Authorizer { return &Authorizer{pool: pool} }

func (a *Authorizer) SystemAccess(ctx context.Context, issuer, subject string, permission Permission) (bool, error) {
	if strings.TrimSpace(issuer) == "" || len(issuer) > 2048 || strings.TrimSpace(subject) == "" || len(subject) > 512 {
		return false, errors.New("issuer and subject are required")
	}
	var roles []string
	switch permission {
	case View:
		roles = []string{"system_admin", "system_reader"}
	case Operate, Admin:
		roles = []string{"system_admin"}
	default:
		return false, errors.New("unsupported system permission")
	}
	var allowed bool
	err := a.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.system_role_bindings b ON b.principal_id = p.id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active'
			AND b.role = ANY($3::text[])
	)`, issuer, subject, roles).Scan(&allowed)
	return allowed, err
}

// ProjectAccess resolves roles only for an already-authenticated external
// principal. Token verification and trust in the issuer belong to authn.
func (a *Authorizer) ProjectAccess(ctx context.Context, issuer, subject, projectID string, permission Permission) (bool, error) {
	if strings.TrimSpace(issuer) == "" || len(issuer) > 2048 || strings.TrimSpace(subject) == "" || len(subject) > 512 || projectID == "" {
		return false, errors.New("issuer, subject, and project ID are required")
	}
	systemRoles, accountRoles, projectRoles, err := allowedRoles(permission)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = a.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.system_role_bindings b ON b.principal_id = p.id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active'
			AND b.role = ANY($4::text[])
		UNION ALL
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.account_role_bindings b ON b.principal_id = p.id
		JOIN latticeve.projects pr ON pr.account_id = b.account_id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active'
			AND pr.id = $3::uuid AND b.role = ANY($5::text[])
		UNION ALL
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.project_role_bindings b ON b.principal_id = p.id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active'
			AND b.project_id = $3::uuid AND b.role = ANY($6::text[])
	)`, issuer, subject, projectID, systemRoles, accountRoles, projectRoles).Scan(&allowed)
	return allowed, err
}

func allowedRoles(permission Permission) ([]string, []string, []string, error) {
	switch permission {
	case View:
		return []string{"system_admin", "system_reader"},
			[]string{"account_admin", "account_reader"},
			[]string{"project_admin", "project_operator", "project_reader"}, nil
	case Operate:
		return []string{"system_admin"}, []string{"account_admin"},
			[]string{"project_admin", "project_operator"}, nil
	case Admin:
		return []string{"system_admin"}, []string{"account_admin"},
			[]string{"project_admin"}, nil
	default:
		return nil, nil, nil, errors.New("unsupported project permission")
	}
}

func (a *Authorizer) AccountAccess(ctx context.Context, issuer, subject, accountID string, permission Permission) (bool, error) {
	if strings.TrimSpace(issuer) == "" || len(issuer) > 2048 || strings.TrimSpace(subject) == "" || len(subject) > 512 || accountID == "" {
		return false, errors.New("issuer, subject, and account ID are required")
	}
	systemRoles, accountRoles, err := allowedAccountRoles(permission)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = a.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.system_role_bindings b ON b.principal_id = p.id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active' AND b.role = ANY($4::text[])
		UNION ALL
		SELECT 1 FROM latticeve.principals p
		JOIN latticeve.account_role_bindings b ON b.principal_id = p.id
		WHERE p.issuer = $1 AND p.subject = $2 AND p.state = 'active' AND b.account_id = $3::uuid AND b.role = ANY($5::text[])
	)`, issuer, subject, accountID, systemRoles, accountRoles).Scan(&allowed)
	return allowed, err
}

func allowedAccountRoles(permission Permission) ([]string, []string, error) {
	switch permission {
	case View:
		return []string{"system_admin", "system_reader"}, []string{"account_admin", "account_reader"}, nil
	case Operate, Admin:
		return []string{"system_admin"}, []string{"account_admin"}, nil
	default:
		return nil, nil, errors.New("unsupported account permission")
	}
}
