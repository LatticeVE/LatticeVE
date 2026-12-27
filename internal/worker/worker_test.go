package worker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/jobs"
)

type fakeStore struct {
	mu          sync.Mutex
	job         jobs.Job
	claimed     bool
	claimErr    error
	renewErr    error
	completeErr error
	failErr     error
	completed   bool
	failed      bool
	failDelay   time.Duration
}

func (s *fakeStore) Claim(context.Context, string, time.Duration) (jobs.Job, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.job, s.claimed, s.claimErr
}
func (s *fakeStore) Renew(context.Context, string, string, int64, time.Duration) error {
	return s.renewErr
}
func (s *fakeStore) Complete(context.Context, string, string, int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = true
	return s.completeErr
}
func (s *fakeStore) Fail(_ context.Context, _, _ string, _ int64, _ error, delay time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed, s.failDelay = true, delay
	return s.failErr
}

type fakeExecutor struct {
	execute func(context.Context, jobs.Job) error
}

func (e fakeExecutor) Execute(ctx context.Context, job jobs.Job) error { return e.execute(ctx, job) }

func testWorker(store *fakeStore, executor Executor) Worker {
	return Worker{ID: "worker-1", LeaseDuration: 60 * time.Millisecond, PollInterval: time.Millisecond, Store: store, Executor: executor}
}

func TestRunOnceCompletesWithFencedJob(t *testing.T) {
	store := &fakeStore{claimed: true, job: jobs.Job{ID: "job-id", FencingToken: 7}}
	worker := testWorker(store, fakeExecutor{execute: func(_ context.Context, job jobs.Job) error {
		if job.FencingToken != 7 {
			t.Fatalf("executor fencing token=%d, want 7", job.FencingToken)
		}
		return nil
	}})
	claimed, err := worker.RunOnce(context.Background())
	if err != nil || !claimed || !store.completed || store.failed {
		t.Fatalf("claimed=%t err=%v complete=%t fail=%t", claimed, err, store.completed, store.failed)
	}
}

func TestRunOnceRecordsFailureWithBoundedBackoff(t *testing.T) {
	store := &fakeStore{claimed: true, job: jobs.Job{ID: "job-id", Attempts: 4}}
	worker := testWorker(store, fakeExecutor{execute: func(context.Context, jobs.Job) error { return errors.New("host unavailable") }})
	claimed, err := worker.RunOnce(context.Background())
	if err != nil || !claimed || !store.failed || store.completed || store.failDelay != 8*time.Second {
		t.Fatalf("claimed=%t err=%v failed=%t completed=%t delay=%s", claimed, err, store.failed, store.completed, store.failDelay)
	}
}

func TestLeaseLossCancelsExecutorAndNeverCompletes(t *testing.T) {
	store := &fakeStore{claimed: true, renewErr: jobs.ErrStaleLease, job: jobs.Job{ID: "job-id", FencingToken: 3}}
	started := make(chan struct{})
	worker := testWorker(store, fakeExecutor{execute: func(ctx context.Context, _ jobs.Job) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}})
	worker.LeaseDuration = 15 * time.Millisecond
	done := make(chan error, 1)
	go func() { _, err := worker.RunOnce(context.Background()); done <- err }()
	<-started
	select {
	case err := <-done:
		if !errors.Is(err, jobs.ErrStaleLease) || store.completed || store.failed {
			t.Fatalf("err=%v completed=%t failed=%t", err, store.completed, store.failed)
		}
	case <-time.After(time.Second):
		t.Fatal("worker did not cancel executor after lease loss")
	}
}

func TestRunOnceWithNoJobDoesNotExecute(t *testing.T) {
	store := &fakeStore{}
	worker := testWorker(store, fakeExecutor{execute: func(context.Context, jobs.Job) error { t.Fatal("executed without a claimed job"); return nil }})
	claimed, err := worker.RunOnce(context.Background())
	if err != nil || claimed {
		t.Fatalf("claimed=%t err=%v", claimed, err)
	}
}

func TestRetryDelayCapsAtFiveMinutes(t *testing.T) {
	if got := retryDelay(20); got != 5*time.Minute {
		t.Fatalf("delay=%s, want 5m", got)
	}
}

type blockingRenewStore struct {
	fakeStore
	renewStarted chan struct{}
}

func (s *blockingRenewStore) Renew(ctx context.Context, _ string, _ string, _ int64, _ time.Duration) error {
	select {
	case <-s.renewStarted:
	default:
		close(s.renewStarted)
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestRunOnceDoesNotBlockOnStuckRenewalWhenExecuteFinishes(t *testing.T) {
	store := &blockingRenewStore{
		fakeStore:    fakeStore{claimed: true, job: jobs.Job{ID: "job-id", FencingToken: 1}},
		renewStarted: make(chan struct{}),
	}
	worker := Worker{ID: "worker-1", LeaseDuration: 30 * time.Millisecond, PollInterval: time.Millisecond, Store: store, Executor: fakeExecutor{
		execute: func(context.Context, jobs.Job) error {
			<-store.renewStarted
			return nil
		},
	}}
	done := make(chan error, 1)
	go func() {
		_, err := worker.RunOnce(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil || !store.completed {
			t.Fatalf("err=%v completed=%t", err, store.completed)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("RunOnce blocked waiting for stuck renewal")
	}
}

type multiClaimStore struct {
	mu        sync.Mutex
	remaining int
}

func (s *multiClaimStore) Claim(context.Context, string, time.Duration) (jobs.Job, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.remaining <= 0 {
		return jobs.Job{}, false, nil
	}
	s.remaining--
	return jobs.Job{ID: "job", FencingToken: 1}, true, nil
}
func (s *multiClaimStore) Renew(context.Context, string, string, int64, time.Duration) error {
	return nil
}
func (s *multiClaimStore) Complete(context.Context, string, string, int64) error {
	return nil
}
func (s *multiClaimStore) Fail(context.Context, string, string, int64, error, time.Duration) error {
	return nil
}

func TestRunContinuesAfterTransientClaimError(t *testing.T) {
	store := &fakeStore{claimed: true, job: jobs.Job{ID: "job-id", FencingToken: 1}}
	store.claimErr = errors.New("database temporarily unavailable")
	var mu sync.Mutex
	executed := 0
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	worker := Worker{
		ID:            "worker-1",
		LeaseDuration: 60 * time.Millisecond,
		PollInterval:  time.Millisecond,
		Store:         store,
		Executor: fakeExecutor{execute: func(context.Context, jobs.Job) error {
			mu.Lock()
			executed++
			mu.Unlock()
			cancel()
			return nil
		}},
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		store.mu.Lock()
		store.claimErr = nil
		store.mu.Unlock()
	}()
	_ = worker.Run(ctx)
	mu.Lock()
	got := executed
	mu.Unlock()
	if got != 1 {
		t.Fatalf("executed %d jobs after transient error, want 1", got)
	}
}

func TestRunDrainsQueuedJobsWithoutWaitingForPollInterval(t *testing.T) {
	store := &multiClaimStore{remaining: 3}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var executed int
	var mu sync.Mutex
	worker := Worker{
		ID:            "worker-1",
		LeaseDuration: 60 * time.Millisecond,
		PollInterval:  5 * time.Second,
		Store:         store,
		Executor: fakeExecutor{execute: func(context.Context, jobs.Job) error {
			mu.Lock()
			executed++
			if executed == 3 {
				cancel()
			}
			mu.Unlock()
			return nil
		}},
	}
	_ = worker.Run(ctx)
	mu.Lock()
	got := executed
	mu.Unlock()
	if got != 3 {
		t.Fatalf("executed %d jobs, want 3 immediately", got)
	}
}
