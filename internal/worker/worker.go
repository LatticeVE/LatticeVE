package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/latticeve/latticeve/internal/jobs"
)

type LeaseStore interface {
	Claim(context.Context, string, time.Duration) (jobs.Job, bool, error)
	Renew(context.Context, string, string, int64, time.Duration) error
	Complete(context.Context, string, string, int64) error
	Fail(context.Context, string, string, int64, error, time.Duration) error
}

// Executor must pass the job's fencing token to the host-side owner and stop
// issuing work when ctx is canceled.
type Executor interface {
	Execute(context.Context, jobs.Job) error
}

type Worker struct {
	ID            string
	LeaseDuration time.Duration
	PollInterval  time.Duration
	Store         LeaseStore
	Executor      Executor
}

func (w Worker) Validate() error {
	if w.ID == "" || w.LeaseDuration < 3*time.Millisecond || w.LeaseDuration > 24*time.Hour || w.PollInterval <= 0 || w.Store == nil || w.Executor == nil {
		return errors.New("worker ID, lease duration, poll interval, store, and executor are required")
	}
	return nil
}

func (w Worker) Run(ctx context.Context) error {
	if err := w.Validate(); err != nil {
		return err
	}
	ticker := time.NewTicker(w.PollInterval)
	defer ticker.Stop()
	backoff := w.PollInterval
	for {
		claimed, err := w.RunOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// A transient lease/store error must not permanently kill the
			// worker loop. Back off and retry, still honoring cancellation.
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
			continue
		}
		backoff = w.PollInterval
		if claimed && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w Worker) RunOnce(ctx context.Context) (bool, error) {
	if err := w.Validate(); err != nil {
		return false, err
	}
	job, ok, err := w.Store.Claim(ctx, w.ID, w.LeaseDuration)
	if err != nil || !ok {
		return ok, err
	}
	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewDone := make(chan error, 1)
	go w.renewWhileRunning(execCtx, cancel, job, renewDone)
	execErr := w.Executor.Execute(execCtx, job)
	cancel()
	renewErr := <-renewDone
	if renewErr != nil {
		return true, fmt.Errorf("job lease renewal failed; execution canceled: %w", renewErr)
	}
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	if execErr != nil {
		if err := w.Store.Fail(ctx, job.ID, w.ID, job.FencingToken, execErr, retryDelay(job.Attempts)); err != nil {
			return true, fmt.Errorf("record job failure: %w", err)
		}
		return true, nil
	}
	if err := w.Store.Complete(ctx, job.ID, w.ID, job.FencingToken); err != nil {
		return true, fmt.Errorf("complete job: %w", err)
	}
	return true, nil
}

func (w Worker) renewWhileRunning(ctx context.Context, cancel context.CancelFunc, job jobs.Job, done chan<- error) {
	interval := w.LeaseDuration / 3
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			done <- nil
			return
		case <-ticker.C:
			renewCtx, renewCancel := context.WithTimeout(ctx, interval)
			err := w.Store.Renew(renewCtx, job.ID, w.ID, job.FencingToken, w.LeaseDuration)
			renewCancel()
			if err != nil {
				if ctx.Err() != nil {
					done <- nil
					return
				}
				cancel()
				done <- err
				return
			}
		}
	}
}

func retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := time.Second
	for i := 1; i < attempt && delay < 5*time.Minute; i++ {
		delay *= 2
	}
	if delay > 5*time.Minute {
		return 5 * time.Minute
	}
	return delay
}
