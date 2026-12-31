package controller

import (
	"context"
	"errors"
	"testing"
	"time"
)

type livenessStore struct {
	ctx    context.CancelFunc
	calls  int
	window time.Duration
	err    error
}

func (s *livenessStore) MarkStaleHostsUnreachable(_ context.Context, olderThan time.Duration) (int64, error) {
	s.calls++
	s.window = olderThan
	s.ctx()
	return 0, s.err
}

func TestRunHostLivenessSweepsImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &livenessStore{ctx: cancel}
	if err := RunHostLiveness(ctx, store, time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.window != time.Minute {
		t.Fatalf("sweeps=%d window=%s", store.calls, store.window)
	}
}

func TestRunHostLivenessReportsSweepErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wantErr := errors.New("database unavailable")
	store := &livenessErrorStore{err: wantErr}
	var gotErr error
	if err := RunHostLiveness(ctx, store, time.Minute, func(err error) {
		gotErr = err
		cancel()
	}); err != nil {
		t.Fatal(err)
	}
	if gotErr != wantErr {
		t.Fatalf("reported error=%v, want %v", gotErr, wantErr)
	}
}

type livenessErrorStore struct {
	err error
}

func (s *livenessErrorStore) MarkStaleHostsUnreachable(context.Context, time.Duration) (int64, error) {
	return 0, s.err
}

func TestRunHostLivenessSuppressesReportsOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &livenessStore{ctx: cancel, err: context.Canceled}
	reports := 0
	if err := RunHostLiveness(ctx, store, time.Minute, func(error) { reports++ }); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("shutdown reported %d loop errors, want 0", reports)
	}
}

type livenessSuccessStore struct {
	calls *int
}

func (s livenessSuccessStore) MarkStaleHostsUnreachable(context.Context, time.Duration) (int64, error) {
	*s.calls++
	return 0, nil
}

func TestRunHostLivenessReportsSuccessfulSweeps(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	reports := 0
	if err := RunHostLiveness(ctx, livenessSuccessStore{calls: &calls}, time.Minute, func(err error) {
		if err != nil {
			t.Fatalf("successful sweep reported error: %v", err)
		}
		reports++
		cancel()
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || reports != 1 {
		t.Fatalf("successful sweep calls=%d reports=%d, want 1/1", calls, reports)
	}
}

func TestRunHostLivenessValidatesTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, timeout := range []time.Duration{0, 29 * time.Second, time.Hour + time.Second} {
		if err := RunHostLiveness(ctx, &livenessStore{ctx: cancel}, timeout, nil); err == nil {
			t.Errorf("accepted unreachable timeout %s", timeout)
		}
	}
}
