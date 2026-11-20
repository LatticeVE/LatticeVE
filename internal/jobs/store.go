package jobs

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrIdempotencyConflict = errors.New("idempotency key was used for a different operation")
	ErrStaleLease          = errors.New("job lease is stale or owned by another worker")
)

type Operation struct {
	ProjectID      string
	ResourceID     string
	Action         string
	IdempotencyKey string
	// Request must contain resource references, never credentials or secrets.
	Request     json.RawMessage
	MaxAttempts int
}

type Job struct {
	ID             string          `json:"id"`
	ProjectID      string          `json:"project_id"`
	ResourceType   string          `json:"resource_type"`
	ResourceID     string          `json:"resource_id"`
	Action         string          `json:"action"`
	IdempotencyKey string          `json:"idempotency_key"`
	Request        json.RawMessage `json:"request"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	FencingToken   int64           `json:"fencing_token"`
	LeaseOwner     *string         `json:"lease_owner,omitempty"`
	LeaseUntil     *time.Time      `json:"lease_until,omitempty"`
	AvailableAt    time.Time       `json:"available_at"`
	LastError      string          `json:"last_error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const jobColumns = `id::text, project_id::text, resource_type, resource_id::text,
	action, idempotency_key, request, status, attempts, max_attempts, fencing_token,
	lease_owner, lease_until, available_at, last_error, created_at, updated_at`

type rowScanner interface{ Scan(...any) error }

func scanJob(row rowScanner) (Job, error) {
	return scanJobExtra(row)
}

func scanJobExtra(row rowScanner, extra ...any) (Job, error) {
	var job Job
	var owner pgtype.Text
	var until pgtype.Timestamptz
	targets := []any{
		&job.ID, &job.ProjectID, &job.ResourceType, &job.ResourceID,
		&job.Action, &job.IdempotencyKey, &job.Request, &job.Status,
		&job.Attempts, &job.MaxAttempts, &job.FencingToken, &owner,
		&until, &job.AvailableAt, &job.LastError, &job.CreatedAt, &job.UpdatedAt,
	}
	targets = append(targets, extra...)
	err := row.Scan(targets...)
	if err != nil {
		return Job{}, err
	}
	if owner.Valid {
		job.LeaseOwner = &owner.String
	}
	if until.Valid {
		job.LeaseUntil = &until.Time
	}
	return job, nil
}

func (s *Store) Submit(ctx context.Context, op Operation) (Job, error) {
	op, err := validateOperation(op)
	if err != nil {
		return Job{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Job{}, err
	}
	defer tx.Rollback(context.Background())
	job, err := SubmitInTx(ctx, tx, op)
	if err != nil {
		return Job{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Job{}, err
	}
	return job, nil
}

// SubmitInTx creates an idempotent operation inside the caller's transaction.
// The caller owns commit/rollback so desired state and its job can be atomic.
func SubmitInTx(ctx context.Context, tx pgx.Tx, op Operation) (Job, error) {
	op, err := validateOperation(op)
	if err != nil {
		return Job{}, err
	}
	id, err := newUUID()
	if err != nil {
		return Job{}, err
	}
	job, err := scanJob(tx.QueryRow(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, max_attempts)
		VALUES ($1, $2, 'vm', $3, $4, $5, $6::jsonb, $7)
		ON CONFLICT (project_id, idempotency_key) DO NOTHING
		RETURNING `+jobColumns, id, op.ProjectID, op.ResourceID, op.Action, op.IdempotencyKey, string(op.Request), op.MaxAttempts))
	if err == nil {
		return job, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Job{}, err
	}
	var sameRequest bool
	job, err = scanJobExtra(tx.QueryRow(ctx, `SELECT `+jobColumns+`,
		resource_type = 'vm' AND resource_id = $3::uuid AND action = $4 AND request = $5::jsonb AND max_attempts = $6
		FROM latticeve.jobs WHERE project_id = $1 AND idempotency_key = $2`,
		op.ProjectID, op.IdempotencyKey, op.ResourceID, op.Action, string(op.Request), op.MaxAttempts), &sameRequest)
	if err != nil {
		return Job{}, err
	}
	if !sameRequest {
		return Job{}, ErrIdempotencyConflict
	}
	return job, nil
}

func validateOperation(op Operation) (Operation, error) {
	if !validUUID(op.ProjectID) || !validUUID(op.ResourceID) {
		return Operation{}, errors.New("project and resource IDs must be UUIDs")
	}
	if op.Action != "create" && op.Action != "start" && op.Action != "stop" && op.Action != "delete" {
		return Operation{}, errors.New("unsupported VM action")
	}
	if !utf8.ValidString(op.IdempotencyKey) || strings.TrimSpace(op.IdempotencyKey) == "" || strings.ContainsRune(op.IdempotencyKey, '\x00') || len([]rune(op.IdempotencyKey)) > 200 {
		return Operation{}, errors.New("idempotency key must be 1-200 characters")
	}
	if len(op.Request) == 0 {
		op.Request = json.RawMessage(`{}`)
	}
	if len(op.Request) > 64*1024 {
		return Operation{}, errors.New("job request exceeds 64 KiB")
	}
	var requestObject map[string]json.RawMessage
	if err := json.Unmarshal(op.Request, &requestObject); err != nil || requestObject == nil {
		return Operation{}, errors.New("job request must be a JSON object")
	}
	if op.MaxAttempts == 0 {
		op.MaxAttempts = 5
	}
	if op.MaxAttempts < 1 || op.MaxAttempts > 20 {
		return Operation{}, errors.New("max attempts must be between 1 and 20")
	}
	return op, nil
}

// The observed generation only advances on confirmed success. An error with
// an unobserved generation must not authorize another lifecycle operation.
const markFailedVM = `
	UPDATE latticeve.virtual_machines AS vm SET state='error', updated_at=now()
	FROM finished AS j WHERE j.status='failed' AND vm.id=j.resource_id AND vm.project_id=j.project_id
		AND vm.desired_generation=j.vm_generation AND vm.observed_generation<j.vm_generation
		AND vm.state=CASE j.action WHEN 'create' THEN 'queued' WHEN 'delete' THEN 'deleting' ELSE 'provisioning' END
`

func (s *Store) Claim(ctx context.Context, worker string, lease time.Duration) (Job, bool, error) {
	if err := validateLease(worker, lease); err != nil {
		return Job{}, false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Job{}, false, err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `WITH finished AS (
		UPDATE latticeve.jobs SET status = 'failed', lease_owner = NULL,
		lease_until = NULL, last_error = 'lease expired after maximum attempts', updated_at = now()
		WHERE status = 'running' AND lease_until <= clock_timestamp() AND attempts >= max_attempts
		RETURNING resource_id, project_id, vm_generation, action, status
	)`+markFailedVM); err != nil {
		return Job{}, false, err
	}
	job, err := scanJob(tx.QueryRow(ctx, `WITH candidate AS (
		SELECT id AS candidate_id FROM latticeve.jobs
		WHERE available_at <= clock_timestamp() AND attempts < max_attempts
			AND (status = 'queued' OR (status = 'running' AND lease_until <= clock_timestamp()))
		ORDER BY available_at, created_at, id
		FOR UPDATE SKIP LOCKED LIMIT 1
	)
	UPDATE latticeve.jobs AS j SET status = 'running', lease_owner = $1,
		lease_until = clock_timestamp() + make_interval(secs => $2::double precision),
		attempts = j.attempts + 1, fencing_token = j.fencing_token + 1,
		updated_at = now()
	FROM candidate WHERE j.id = candidate.candidate_id
	RETURNING `+jobColumns, worker, lease.Seconds()))
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return Job{}, false, err
		}
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Job{}, false, err
	}
	return job, true, nil
}

func (s *Store) Renew(ctx context.Context, id, worker string, token int64, lease time.Duration) error {
	if err := validateLease(worker, lease); err != nil {
		return err
	}
	return s.updateLease(ctx, `UPDATE latticeve.jobs SET lease_until = clock_timestamp() + make_interval(secs => $4::double precision), updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()`,
		id, worker, token, lease.Seconds())
}

func (s *Store) Complete(ctx context.Context, id, worker string, token int64) error {
	if err := validateLeaseIdentity(id, worker, token); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var projectID, vmID, action string
	var generation pgtype.Int8
	err = tx.QueryRow(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', lease_owner = NULL,
		lease_until = NULL, last_error = '', updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()
		RETURNING project_id::text, resource_id::text, action, vm_generation`, id, worker, token).
		Scan(&projectID, &vmID, &action, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrStaleLease
	}
	if err != nil {
		return err
	}
	if !generation.Valid {
		var managed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id=$1 AND project_id=$2)`, vmID, projectID).Scan(&managed); err != nil {
			return err
		}
		if managed {
			return ErrStaleLease
		}
	} else {
		expected, target := "provisioning", "stopped"
		switch action {
		case "create":
			expected = "queued"
		case "start":
			target = "running"
		case "delete":
			expected, target = "deleting", "deleted"
		}
		tag, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
			SET state=$4, observed_generation=$3, updated_at=now()
			WHERE project_id=$1 AND id=$2 AND desired_generation=$3 AND state=$5 AND observed_generation<$3`,
			projectID, vmID, generation.Int64, target, expected)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrStaleLease
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) Fail(ctx context.Context, id, worker string, token int64, cause error, retryAfter time.Duration) error {
	if cause == nil || retryAfter < 0 || retryAfter > 24*time.Hour {
		return errors.New("failure cause and retry delay (0-24h) are required")
	}
	if err := validateLeaseIdentity(id, worker, token); err != nil {
		return err
	}
	message := strings.ReplaceAll(strings.ToValidUTF8(cause.Error(), "?"), "\x00", "?")
	if len(message) > 2048 {
		message = message[:2048]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	var count int
	err := s.pool.QueryRow(ctx, `WITH finished AS (
		UPDATE latticeve.jobs SET
		status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
		available_at = clock_timestamp() + make_interval(secs => $5::double precision),
		lease_owner = NULL, lease_until = NULL, last_error = $4, updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()
		RETURNING resource_id, project_id, vm_generation, action, status
	), mark_vm AS (`+markFailedVM+`)
	SELECT count(*) FROM finished`, id, worker, token, message, retryAfter.Seconds()).Scan(&count)
	if err == nil && count != 1 {
		return ErrStaleLease
	}
	return err
}

func (s *Store) updateLease(ctx context.Context, query string, args ...any) error {
	if len(args) < 3 {
		return errors.New("valid job ID, worker, and fencing token are required")
	}
	id, idOK := args[0].(string)
	worker, workerOK := args[1].(string)
	token, tokenOK := args[2].(int64)
	if !idOK || !workerOK || !tokenOK {
		return errors.New("valid job ID, worker, and fencing token are required")
	}
	if err := validateLeaseIdentity(id, worker, token); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrStaleLease
	}
	return nil
}

func validateLeaseIdentity(id, worker string, token int64) error {
	if !validUUID(id) || strings.TrimSpace(worker) == "" || token <= 0 {
		return errors.New("valid job ID, worker, and fencing token are required")
	}
	return nil
}

func validateLease(worker string, lease time.Duration) error {
	if strings.TrimSpace(worker) == "" || len(worker) > 128 || !utf8.ValidString(worker) {
		return errors.New("worker ID must be 1-128 characters")
	}
	if lease < time.Millisecond || lease > 24*time.Hour {
		return errors.New("lease duration must be between 1ms and 24h")
	}
	return nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate job ID: %w", err)
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
