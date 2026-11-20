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
	return s.job, s.claimed, nil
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
