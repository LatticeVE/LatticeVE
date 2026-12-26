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
