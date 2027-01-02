package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

type fakeTaskStore struct {
	mu                  sync.Mutex
	tasks               []catalog.HostVMTask
	completed           []string
	failed              []string
	renewErr            error
	claimTraceparent    string
	completeTraceparent string
}

func traceparentFromContext(ctx context.Context) string {
	carrier := propagation.HeaderCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

func (f *fakeTaskStore) Claim(ctx context.Context, _ time.Duration) (catalog.HostVMTask, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimTraceparent = traceparentFromContext(ctx)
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

func (f *fakeTaskStore) Complete(ctx context.Context, jobID string, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completed = append(f.completed, jobID)
	f.completeTraceparent = traceparentFromContext(ctx)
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

func TestTaskClientNilReceiverGuards(t *testing.T) {
	var client *TaskClient
	if _, _, err := client.Claim(context.Background(), 30*time.Second); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("nil Claim error = %v", err)
	}
	for name, err := range map[string]error{
		"Renew":    client.Renew(context.Background(), "job-1", 1, 30*time.Second),
		"Complete": client.Complete(context.Background(), "job-1", 1),
		"Fail":     client.Fail(context.Background(), "job-1", 1, errors.New("boom"), time.Second),
	} {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("nil %s error = %v", name, err)
		}
	}
	if _, err := client.OpenRawTemplate(context.Background(), "00000000-0000-4000-8000-000000000001"); err == nil || !strings.Contains(err.Error(), "invalid template download request") {
		t.Fatalf("nil OpenRawTemplate error = %v", err)
	}
	empty := &TaskClient{}
	if _, _, err := empty.Claim(context.Background(), 30*time.Second); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("empty Claim error = %v", err)
	}
	if err := empty.Complete(context.Background(), "job-1", 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("empty Complete error = %v", err)
	}
}

func TestRunTaskOncePropagatesTraceContext(t *testing.T) {
	oldProvider := otel.GetTracerProvider()
	oldPropagator := otel.GetTextMapPropagator()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(oldProvider)
		otel.SetTextMapPropagator(oldPropagator)
	})
	store := &fakeTaskStore{tasks: []catalog.HostVMTask{{JobID: "job-trace", Action: "start", FencingToken: 1}}}
	exec := fakeTaskExec{fn: func(ctx context.Context, _ catalog.HostVMTask) error {
		if traceparentFromContext(ctx) == "" {
			t.Fatal("execution context is missing traceparent")
		}
		return nil
	}}
	if claimed, err := runTaskOnce(context.Background(), store, exec, 30*time.Second); err != nil || !claimed {
		t.Fatalf("runTaskOnce: claimed=%t err=%v", claimed, err)
	}
	if store.claimTraceparent == "" || store.completeTraceparent == "" {
		t.Fatalf("traceparent missing: claim=%q complete=%q", store.claimTraceparent, store.completeTraceparent)
	}
	claimParts := strings.Split(store.claimTraceparent, "-")
	completeParts := strings.Split(store.completeTraceparent, "-")
	if len(claimParts) < 2 || len(completeParts) < 2 || claimParts[1] != completeParts[1] {
		t.Fatalf("claim and completion trace IDs differ: claim=%q complete=%q", store.claimTraceparent, store.completeTraceparent)
	}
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

func TestTaskClientLongPollWaitSecondsAndTimeoutOverride(t *testing.T) {
	var gotWait atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseSeconds int `json:"lease_seconds"`
			WaitSeconds  int `json:"wait_seconds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotWait.Store(int64(req.WaitSeconds))
		// Sleep longer than the HeartbeatClient's short HTTP timeout to prove cloning overrides it.
		time.Sleep(120 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{"job_id": "job-lp", "action": "start", "fencing_token": 7},
		})
	}))
	defer srv.Close()

	hb := &HeartbeatClient{
		endpoint: srv.URL + "/api/agent/v1/heartbeat",
		base:     srv.URL,
		hostID:   "host-1",
		client:   &http.Client{Timeout: 40 * time.Millisecond},
	}
	tc, err := NewTaskClient(hb)
	if err != nil {
		t.Fatal(err)
	}
	tc.ClaimWait = 2 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	task, ok, err := tc.Claim(ctx, 30*time.Second)
	if err != nil || !ok || task.JobID != "job-lp" {
		t.Fatalf("Claim = (%#v, %t, %v)", task, ok, err)
	}
	if got := gotWait.Load(); got != 2 {
		t.Fatalf("wait_seconds = %d, want 2", got)
	}
}

type fastEmptyLongPollStore struct {
	fakeTaskStore
	claims atomic.Int64
}

func (f *fastEmptyLongPollStore) ClaimWaitDuration() time.Duration {
	return 20 * time.Second
}

func (f *fastEmptyLongPollStore) Claim(context.Context, time.Duration) (catalog.HostVMTask, bool, error) {
	f.claims.Add(1)
	return catalog.HostVMTask{}, false, nil
}

func TestRunTaskLoopWithMetricsPreventsImmediate204Spin(t *testing.T) {
	store := &fastEmptyLongPollStore{}
	exec := fakeTaskExec{fn: func(context.Context, catalog.HostVMTask) error { return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()
	_ = RunTaskLoopWithMetrics(ctx, store, exec, 30*time.Second, 120*time.Millisecond, nil, nil)
	if got := store.claims.Load(); got > 3 {
		t.Fatalf("expected immediate 204 to respect pollInterval, got %d claims", got)
	}
}
