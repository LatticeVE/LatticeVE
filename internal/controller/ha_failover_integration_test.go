package controller_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/controller"
	"github.com/latticeve/latticeve/internal/database"
	"github.com/latticeve/latticeve/internal/jobs"
)

func TestControllerHAFailoverPostgres(t *testing.T) {
	dsn := os.Getenv("LATTICEVE_TEST_HA_DATABASE_URL")
	if dsn == "" {
		t.Skip("LATTICEVE_TEST_HA_DATABASE_URL not set")
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "ha-integration-test-secret-key")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	poolA, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer poolA.Close()

	poolB, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer poolB.Close()

	var db string
	if err := poolA.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil || db != "latticeve_ha_disposable_test" {
		t.Fatalf("dedicated latticeve_ha_disposable_test database required (got %q): %v", db, err)
	}

	if _, err := poolA.Exec(ctx, "DROP SCHEMA IF EXISTS latticeve CASCADE"); err != nil {
		t.Fatalf("drop schema: %v", err)
	}
	if err := database.Migrate(ctx, poolA); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := database.Ready(ctx, poolA); err != nil {
		t.Fatalf("poolA ready: %v", err)
	}
	if err := database.Ready(ctx, poolB); err != nil {
		t.Fatalf("poolB ready: %v", err)
	}

	catA := database.NewCatalog(poolA)
	catB := database.NewCatalog(poolB)

	t.Run("graceful_leader_failover_and_mutual_exclusion", func(t *testing.T) {
		const (
			leaseName = "controller-loops-ha-test"
			ttl       = 3 * time.Second
		)

		ctxA, cancelA := context.WithCancel(ctx)
		ctxB, cancelB := context.WithCancel(ctx)
		defer cancelA()
		defer cancelB()

		var activeLeaders atomic.Int32
		var overlapDetected atomic.Bool

		aStarted := make(chan struct{})
		aStopped := make(chan struct{})
		bStarted := make(chan struct{})
		bStopped := make(chan struct{})
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = controller.RunAsLeader(ctxA, catA, leaseName, "ctrl-a", ttl, func(leadCtx context.Context) {
				if activeLeaders.Add(1) > 1 {
					overlapDetected.Store(true)
				}
				close(aStarted)
				<-leadCtx.Done()
				activeLeaders.Add(-1)
				close(aStopped)
			}, nil)
		}()

		select {
		case <-aStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("ctrl-a did not become leader within 5s")
		}

		var tokenA int64
		if err := poolA.QueryRow(ctx, "SELECT fencing_token FROM latticeve.controller_leases WHERE lease_name = $1", leaseName).Scan(&tokenA); err != nil {
			t.Fatalf("query tokenA: %v", err)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = controller.RunAsLeader(ctxB, catB, leaseName, "ctrl-b", ttl, func(leadCtx context.Context) {
				if activeLeaders.Add(1) > 1 {
					overlapDetected.Store(true)
				}
				close(bStarted)
				<-leadCtx.Done()
				activeLeaders.Add(-1)
				close(bStopped)
			}, nil)
		}()

		select {
		case <-bStarted:
			t.Fatal("ctrl-b became leader while ctrl-a held active lease")
		case <-time.After(1500 * time.Millisecond):
		}

		cancelA()
		select {
		case <-aStopped:
		case <-time.After(5 * time.Second):
			t.Fatal("ctrl-a did not stop leading after cancel")
		}

		select {
		case <-bStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("ctrl-b did not take over after ctrl-a shutdown")
		}

		var tokenB int64
		if err := poolB.QueryRow(ctx, "SELECT fencing_token FROM latticeve.controller_leases WHERE lease_name = $1", leaseName).Scan(&tokenB); err != nil {
			t.Fatalf("query tokenB: %v", err)
		}
		if tokenB <= tokenA {
			t.Fatalf("expected fencing token to advance on failover: tokenA=%d tokenB=%d", tokenA, tokenB)
		}
		if overlapDetected.Load() {
			t.Fatal("overlapping leader execution detected")
		}

		cancelB()
		select {
		case <-bStopped:
		case <-time.After(5 * time.Second):
			t.Fatal("ctrl-b did not stop leading after cancel")
		}
		wg.Wait()
	})

	t.Run("unclean_crash_ttl_expiry_and_stale_fencing", func(t *testing.T) {
		const (
			leaseName = "controller-crash-ha-test"
			ttl       = 3 * time.Second
		)

		tok1, ok, err := catA.AcquireOrRenewLease(ctx, leaseName, "ctrl-crashed", ttl)
		if err != nil || !ok || tok1 != 1 {
			t.Fatalf("initial AcquireOrRenewLease = (tok=%d, ok=%t, err=%v), want (1, true, nil)", tok1, ok, err)
		}

		if tok, acquired, err := catB.AcquireOrRenewLease(ctx, leaseName, "ctrl-standby", ttl); err != nil || acquired {
			t.Fatalf("standby acquired active lease: (tok=%d, acquired=%t, err=%v)", tok, acquired, err)
		}

		var tok2 int64
		var acquired bool
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			tok2, acquired, err = catB.AcquireOrRenewLease(ctx, leaseName, "ctrl-standby", ttl)
			if err != nil {
				t.Fatalf("standby poll AcquireOrRenewLease error: %v", err)
			}
			if acquired {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !acquired {
			t.Fatal("standby did not acquire lease after crashed holder TTL expired")
		}
		if tok2 <= tok1 {
			t.Fatalf("expected fencing token to advance after TTL takeover: tok1=%d tok2=%d", tok1, tok2)
		}

		if tok, ok, err := catA.AcquireOrRenewLease(ctx, leaseName, "ctrl-crashed", ttl); err != nil || ok {
			t.Fatalf("crashed holder re-acquired standby lease: (tok=%d, ok=%t, err=%v)", tok, ok, err)
		}

		if err := catA.ReleaseLease(ctx, leaseName, "ctrl-crashed"); err != nil {
			t.Fatalf("stale ReleaseLease error: %v", err)
		}
		if tok, ok, err := catB.AcquireOrRenewLease(ctx, leaseName, "ctrl-standby", ttl); err != nil || !ok || tok != tok2 {
			t.Fatalf("standby lease revoked by stale holder release: (tok=%d, ok=%t, err=%v), want tok=%d", tok, ok, err, tok2)
		}
		if tok, ok, err := catA.AcquireOrRenewLease(ctx, leaseName, "ctrl-crashed", ttl); err != nil || ok {
			t.Fatalf("crashed holder acquired lease after its stale release: (tok=%d, ok=%t, err=%v)", tok, ok, err)
		}

		if err := catB.ReleaseLease(ctx, leaseName, "ctrl-standby"); err != nil {
			t.Fatalf("clean ReleaseLease error: %v", err)
		}
	})

	t.Run("concurrent_job_claim_zero_duplicates_and_stale_token_rejection", func(t *testing.T) {
		acct, err := catA.CreateAccount(ctx, "ha-jobs-account")
		if err != nil {
			t.Fatalf("create account: %v", err)
		}
		proj, err := catA.CreateProject(ctx, acct.ID, "ha-jobs-project", nil)
		if err != nil {
			t.Fatalf("create project: %v", err)
		}

		storeA := jobs.NewStore(poolA)
		storeB := jobs.NewStore(poolB)

		const totalJobs = 12
		for i := range totalJobs {
			if _, err := storeA.Submit(ctx, jobs.Operation{
				ProjectID:      proj.ID,
				ResourceID:     fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
				Action:         "start",
				IdempotencyKey: fmt.Sprintf("ha-job-%d", i+1),
				Request:        json.RawMessage(`{}`),
			}); err != nil {
				t.Fatalf("submit job %d: %v", i+1, err)
			}
		}

		var mu sync.Mutex
		execCount := make(map[string]int, totalJobs)
		var completed atomic.Int32
		errCh := make(chan error, 2)

		workerCtx, cancelWorkers := context.WithTimeout(ctx, 15*time.Second)
		defer cancelWorkers()

		runWorker := func(name string, store *jobs.Store) {
			for workerCtx.Err() == nil && completed.Load() < totalJobs {
				job, claimed, err := store.Claim(workerCtx, name, 10*time.Second)
				if err != nil {
					if workerCtx.Err() == nil {
						errCh <- fmt.Errorf("%s claim: %w", name, err)
					}
					return
				}
				if !claimed {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				mu.Lock()
				execCount[job.ID]++
				mu.Unlock()
				time.Sleep(15 * time.Millisecond)
				if err := store.Renew(workerCtx, job.ID, name, job.FencingToken, 10*time.Second); err != nil {
					errCh <- fmt.Errorf("%s renew %s: %w", name, job.ID, err)
					return
				}
				if err := store.Complete(workerCtx, job.ID, name, job.FencingToken); err != nil {
					errCh <- fmt.Errorf("%s complete %s: %w", name, job.ID, err)
					return
				}
				completed.Add(1)
			}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			runWorker("worker-a", storeA)
		}()
		go func() {
			defer wg.Done()
			runWorker("worker-b", storeB)
		}()
		wg.Wait()
		close(errCh)

		for err := range errCh {
			t.Fatal(err)
		}
		if got := completed.Load(); got != totalJobs {
			t.Fatalf("completed jobs = %d, want %d", got, totalJobs)
		}
		if len(execCount) != totalJobs {
			t.Fatalf("distinct executed jobs = %d, want %d", len(execCount), totalJobs)
		}
		for id, count := range execCount {
			if count != 1 {
				t.Fatalf("job %s executed %d times, want 1", id, count)
			}
		}

		var succeededCount int
		if err := poolA.QueryRow(ctx, "SELECT count(*) FROM latticeve.jobs WHERE project_id = $1 AND status = 'succeeded'", proj.ID).Scan(&succeededCount); err != nil || succeededCount != totalJobs {
			t.Fatalf("succeeded count in DB = %d (err=%v), want %d", succeededCount, err, totalJobs)
		}

		// Verify stale owner and stale fencing token are rejected.
		if _, err := storeA.Submit(ctx, jobs.Operation{
			ProjectID:      proj.ID,
			ResourceID:     "00000000-0000-4000-8000-000000000099",
			Action:         "start",
			IdempotencyKey: "ha-job-stale-check",
			Request:        json.RawMessage(`{}`),
		}); err != nil {
			t.Fatalf("submit stale-check job: %v", err)
		}
		job, claimed, err := storeA.Claim(ctx, "worker-a", 10*time.Second)
		if err != nil || !claimed {
			t.Fatalf("claim stale-check job: claimed=%t err=%v", claimed, err)
		}
		if err := storeB.Complete(ctx, job.ID, "worker-b", job.FencingToken); !errors.Is(err, jobs.ErrStaleLease) {
			t.Fatalf("wrong-worker Complete err=%v, want ErrStaleLease", err)
		}
		if err := storeA.Complete(ctx, job.ID, "worker-a", job.FencingToken+99); !errors.Is(err, jobs.ErrStaleLease) {
			t.Fatalf("wrong-token Complete err=%v, want ErrStaleLease", err)
		}
		if err := storeA.Complete(ctx, job.ID, "worker-a", job.FencingToken); err != nil {
			t.Fatalf("valid Complete err=%v", err)
		}
	})

	t.Run("cross_replica_idempotency_key_race", func(t *testing.T) {
		const (
			scopeKey = "POST:/api/v1/projects/test/vms"
			key      = "ha-race-key-1"
		)
		reqHash := sha256.Sum256([]byte(`{"name":"ha-idem-vm"}`))

		type result struct {
			exists    bool
			completed bool
			err       error
		}
		const contenders = 8
		start := make(chan struct{})
		results := make([]result, contenders)
		var wg sync.WaitGroup
		for i := range contenders {
			cat := catA
			if i%2 == 1 {
				cat = catB
			}
			wg.Add(1)
			go func(idx int, c *database.Catalog) {
				defer wg.Done()
				<-start
				rec, exists, err := c.ReserveAPIIdempotencyKey(ctx, scopeKey, key, reqHash[:], time.Hour)
				results[idx] = result{exists: exists, completed: rec.Completed, err: err}
			}(i, cat)
		}
		close(start)
		wg.Wait()

		winners := 0
		for i, r := range results {
			if r.err != nil {
				t.Fatalf("contender %d unexpected error: %v", i, r.err)
			}
			if !r.exists {
				winners++
			} else if r.completed {
				t.Fatalf("contender %d observed completed record before winner completed", i)
			}
		}
		if winners != 1 {
			t.Fatalf("idempotency reservation winners = %d, want 1", winners)
		}

		wantBody := `{"id":"vm-1"}`
		if err := catA.CompleteAPIIdempotencyKey(ctx, scopeKey, key, 201, []byte(wantBody)); err != nil {
			t.Fatalf("complete idempotency key: %v", err)
		}

		for name, c := range map[string]*database.Catalog{"poolA": catA, "poolB": catB} {
			rec, exists, err := c.ReserveAPIIdempotencyKey(ctx, scopeKey, key, reqHash[:], time.Hour)
			if err != nil {
				t.Fatalf("%s replay error: %v", name, err)
			}
			if !exists || !rec.Completed || rec.StatusCode != 201 || string(rec.ResponseBody) != wantBody {
				t.Fatalf("%s replay = (exists=%t, completed=%t, status=%d, body=%q), want (true, true, 201, %q)",
					name, exists, rec.Completed, rec.StatusCode, string(rec.ResponseBody), wantBody)
			}
		}
	})
}
