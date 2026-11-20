package database

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/catalog"
)

type Catalog struct {
	pool *pgxpool.Pool
}

func NewCatalog(pool *pgxpool.Pool) *Catalog { return &Catalog{pool: pool} }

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
	defer tx.Rollback(ctx)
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

func mapConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return catalog.ErrConflict
	}
	return err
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
