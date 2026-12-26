package hostagent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeTaskStore struct {
	mu        sync.Mutex
	tasks     []catalog.HostVMTask
	completed []string
	failed    []string
	renewErr  error
}

func (f *fakeTaskStore) Claim(context.Context, time.Duration) (catalog.HostVMTask, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tasks) == 0 {
		return catalog.HostVMTask{}, false, nil
	}
	t := f.tasks[0]
	f.tasks = f.tasks[1:]
	return t, true, nil
}

func (f *fakeTaskStore) Renew(context.Context, string, int64, time.Duration) error {
	return f.renewErr
}

func (f *fakeTaskStore) Complete(_ context.Context, jobID string, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completed = append(f.completed, jobID)
	return nil
}

func (f *fakeTaskStore) Fail(_ context.Context, jobID string, _ int64, _ error, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed = append(f.failed, jobID)
	return nil
}

type fakeTaskExec struct {
	fn func(context.Context, catalog.HostVMTask) error
}

func (e fakeTaskExec) Execute(ctx context.Context, task catalog.HostVMTask) error {
	return e.fn(ctx, task)
}

func TestRunTaskOnceCompleteAndFail(t *testing.T) {
	store := &fakeTaskStore{
		tasks: []catalog.HostVMTask{
			{JobID: "job-1", Action: "create", FencingToken: 1},
			{JobID: "job-2", Action: "start", FencingToken: 2},
		},
	}
	exec := fakeTaskExec{fn: func(_ context.Context, task catalog.HostVMTask) error {
		if task.JobID == "job-2" {
			return errors.New("start error")
		}
		return nil
	}}
	if claimed, err := runTaskOnce(context.Background(), store, exec, 30*time.Second); err != nil || !claimed {
		t.Fatalf("job-1: claimed=%t err=%v", claimed, err)
	}
	if claimed, err := runTaskOnce(context.Background(), store, exec, 30*time.Second); err != nil || !claimed {
		t.Fatalf("job-2: claimed=%t err=%v", claimed, err)
	}
	if claimed, err := runTaskOnce(context.Background(), store, exec, 30*time.Second); err != nil || claimed {
		t.Fatalf("empty: claimed=%t err=%v", claimed, err)
	}
	if len(store.completed) != 1 || store.completed[0] != "job-1" || len(store.failed) != 1 || store.failed[0] != "job-2" {
		t.Fatalf("completed=%v failed=%v", store.completed, store.failed)
	}
}
