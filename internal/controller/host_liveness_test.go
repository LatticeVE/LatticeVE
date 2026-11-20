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
	store := &livenessStore{ctx: cancel, err: wantErr}
	var gotErr error
	if err := RunHostLiveness(ctx, store, time.Minute, func(err error) { gotErr = err }); err != nil {
		t.Fatal(err)
	}
	if gotErr != wantErr {
		t.Fatalf("reported error=%v, want %v", gotErr, wantErr)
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
