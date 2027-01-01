package controller

import (
	"context"
	"sync"
	"testing"
	"time"
)

type memoryLeaseStore struct {
	mu      sync.Mutex
	holder  string
	until   time.Time
	token   int64
	release int
}

func (s *memoryLeaseStore) AcquireOrRenewLease(_ context.Context, _, holderID string, ttl time.Duration) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.holder == "" || s.holder == holderID || !now.Before(s.until) {
		if s.holder != holderID {
			s.token++
		}
		s.holder = holderID
		s.until = now.Add(ttl)
		return s.token, true, nil
	}
	return 0, false, nil
}

func (s *memoryLeaseStore) ReleaseLease(_ context.Context, _, holderID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holder == holderID {
		s.holder = ""
		s.until = time.Time{}
		s.release++
	}
	return nil
}

func TestRunAsLeaderMutualExclusionAndFailover(t *testing.T) {
	store := &memoryLeaseStore{}
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	aStarted := make(chan struct{})
	aStopped := make(chan struct{})
	bStarted := make(chan struct{})

	go func() {
		_ = RunAsLeader(ctxA, store, "controller-loops", "ctrl-a", 60*time.Millisecond, func(c context.Context) {
			close(aStarted)
			<-c.Done()
			close(aStopped)
		}, nil)
	}()
	<-aStarted

	go func() {
		_ = RunAsLeader(ctxB, store, "controller-loops", "ctrl-b", 60*time.Millisecond, func(c context.Context) {
			close(bStarted)
			<-c.Done()
		}, nil)
	}()

	// B must not start while A holds the lease.
	select {
	case <-bStarted:
		t.Fatal("standby controller became leader while active lease was held")
	case <-time.After(80 * time.Millisecond):
	}

	// Shut down A; B must take over.
	cancelA()
	<-aStopped
	select {
	case <-bStarted:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("standby controller did not take over after leader shutdown")
	}

	cancelB()
	time.Sleep(30 * time.Millisecond)
	store.mu.Lock()
	rel := store.release
	store.mu.Unlock()
	if rel < 2 {
		t.Fatalf("expected both leaders to release lease on shutdown, got %d", rel)
	}
}

type blockingRenewLeaseStore struct {
	mu       sync.Mutex
	attempts int
	unblock  chan struct{}
}

func (s *blockingRenewLeaseStore) AcquireOrRenewLease(_ context.Context, _, _ string, _ time.Duration) (int64, bool, error) {
	s.mu.Lock()
	s.attempts++
	n := s.attempts
	s.mu.Unlock()
	if n == 1 {
		return 1, true, nil
	}
	<-s.unblock
	return 0, false, nil
}

func (s *blockingRenewLeaseStore) ReleaseLease(_ context.Context, _, _ string) error {
	return nil
}

func TestRunAsLeaderCancelsOnStalledRenewalPastTTL(t *testing.T) {
	const ttl = 90 * time.Millisecond
	store := &blockingRenewLeaseStore{unblock: make(chan struct{})}
	defer close(store.unblock)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startedAt := make(chan time.Time, 1)
	canceledAt := make(chan time.Time, 1)
	go func() {
		_ = RunAsLeader(ctx, store, "controller-loops", "ctrl-stalled", ttl, func(leadCtx context.Context) {
			startedAt <- time.Now()
			<-leadCtx.Done()
			canceledAt <- time.Now()
		}, nil)
	}()

	start := <-startedAt
	select {
	case end := <-canceledAt:
		elapsed := end.Sub(start)
		if elapsed > ttl+80*time.Millisecond {
			t.Fatalf("leadCtx canceled too late after stalled renewal: elapsed=%v ttl=%v", elapsed, ttl)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("leadCtx was not canceled when lease renewal stalled past TTL")
	}
}
