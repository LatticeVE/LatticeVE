package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

type TaskClient struct {
	heartbeat *HeartbeatClient
	ClaimWait time.Duration
}

const maxTaskClaimWait = 25 * time.Second

func (c *TaskClient) ClaimWaitDuration() time.Duration {
	if c == nil || c.ClaimWait <= 0 {
		return 0
	}
	if c.ClaimWait > maxTaskClaimWait {
		return maxTaskClaimWait
	}
	return c.ClaimWait
}

func NewTaskClient(heartbeat *HeartbeatClient) (*TaskClient, error) {
	if heartbeat == nil || heartbeat.httpClient() == nil {
		return nil, errors.New("task client requires a configured heartbeat client")
	}
	return &TaskClient{heartbeat: heartbeat}, nil
}

func (c *TaskClient) Claim(ctx context.Context, lease time.Duration) (catalog.HostVMTask, bool, error) {
	if c == nil || c.heartbeat == nil {
		return catalog.HostVMTask{}, false, errors.New("task client is not configured")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return catalog.HostVMTask{}, false, errors.New("task client is not configured")
	}
	seconds := int(lease.Seconds())
	if seconds < 10 {
		seconds = 10
	}
	if seconds > 600 {
		seconds = 600
	}
	wait := c.ClaimWaitDuration()
	waitSeconds := 0
	reqClient := httpClient
	if wait > 0 {
		waitSeconds = int(wait.Seconds())
		if waitSeconds < 1 {
			waitSeconds = 1
		}
		if waitSeconds > int(maxTaskClaimWait.Seconds()) {
			waitSeconds = int(maxTaskClaimWait.Seconds())
		}
		// Clone client without short request timeout so ctx controls long-poll deadline.
		cloned := *httpClient
		cloned.Timeout = 0
		reqClient = &cloned
	}
	body, err := json.Marshal(struct {
		LeaseSeconds int `json:"lease_seconds"`
		WaitSeconds  int `json:"wait_seconds,omitempty"`
	}{seconds, waitSeconds})
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.heartbeat.baseURL()+"/api/agent/v1/tasks/claim", bytes.NewReader(body))
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := reqClient.Do(req)
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return catalog.HostVMTask{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return catalog.HostVMTask{}, false, fmt.Errorf("claim task returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024+1))
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	if len(data) > 64*1024 {
		return catalog.HostVMTask{}, false, errors.New("claim task response too large")
	}
	var out struct {
		Task catalog.HostVMTask `json:"task"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return catalog.HostVMTask{}, false, err
	}
	return out.Task, true, nil
}

func (c *TaskClient) Renew(ctx context.Context, jobID string, fencingToken int64, lease time.Duration) error {
	seconds := int(lease.Seconds())
	if seconds < 10 {
		seconds = 10
	}
	if seconds > 600 {
		seconds = 600
	}
	return c.postTaskAction(ctx, "/api/agent/v1/tasks/"+strings.ToLower(jobID)+"/renew", struct {
		FencingToken int64 `json:"fencing_token"`
		LeaseSeconds int   `json:"lease_seconds"`
	}{fencingToken, seconds})
}

func (c *TaskClient) Complete(ctx context.Context, jobID string, fencingToken int64) error {
	return c.CompleteWithVMState(ctx, jobID, fencingToken, "")
}

func (c *TaskClient) CompleteWithVMState(ctx context.Context, jobID string, fencingToken int64, vmState string) error {
	return c.CompleteWithResult(ctx, jobID, fencingToken, vmState, nil)
}

func (c *TaskClient) CompleteWithResult(ctx context.Context, jobID string, fencingToken int64, vmState string, backupResult *catalog.HostBackupResult) error {
	return c.postTaskAction(ctx, "/api/agent/v1/tasks/"+strings.ToLower(jobID)+"/complete", struct {
		FencingToken int64                     `json:"fencing_token"`
		VMState      string                    `json:"vm_state,omitempty"`
		BackupResult *catalog.HostBackupResult `json:"backup_result,omitempty"`
	}{fencingToken, vmState, backupResult})
}

func (c *TaskClient) Fail(ctx context.Context, jobID string, fencingToken int64, cause error, retryAfter time.Duration) error {
	msg := "execution failed"
	if cause != nil && strings.TrimSpace(cause.Error()) != "" {
		msg = cause.Error()
	}
	return c.postTaskAction(ctx, "/api/agent/v1/tasks/"+strings.ToLower(jobID)+"/fail", struct {
		FencingToken      int64  `json:"fencing_token"`
		Error             string `json:"error"`
		RetryAfterSeconds int    `json:"retry_after_seconds"`
	}{fencingToken, msg, int(retryAfter.Seconds())})
}

func (c *TaskClient) OpenRawTemplate(ctx context.Context, templateID string) (io.ReadCloser, error) {
	if c == nil || c.heartbeat == nil || !catalog.ValidUUID(templateID) {
		return nil, errors.New("invalid template download request")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return nil, errors.New("invalid template download request")
	}
	// Clone client without short request timeout for large template streaming.
	streamClient := *httpClient
	streamClient.Timeout = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.heartbeat.baseURL()+"/api/agent/v1/templates/"+strings.ToLower(templateID)+"/raw", nil)
	if err != nil {
		return nil, err
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download raw template returned HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (c *TaskClient) OpenTemplateKernel(ctx context.Context, templateID string) (io.ReadCloser, error) {
	if c == nil || c.heartbeat == nil || !catalog.ValidUUID(templateID) {
		return nil, errors.New("invalid template kernel download request")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return nil, errors.New("invalid template kernel download request")
	}
	streamClient := *httpClient
	streamClient.Timeout = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.heartbeat.baseURL()+"/api/agent/v1/templates/"+strings.ToLower(templateID)+"/kernel", nil)
	if err != nil {
		return nil, err
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download template kernel returned HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (c *TaskClient) OpenRawISO(ctx context.Context, isoID string) (io.ReadCloser, error) {
	if c == nil || c.heartbeat == nil || !catalog.ValidUUID(isoID) {
		return nil, errors.New("invalid ISO download request")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return nil, errors.New("invalid ISO download request")
	}
	streamClient := *httpClient
	streamClient.Timeout = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.heartbeat.baseURL()+"/api/agent/v1/isos/"+strings.ToLower(isoID)+"/raw", nil)
	if err != nil {
		return nil, err
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download raw ISO returned HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (c *TaskClient) UploadExportTemplate(ctx context.Context, jobID string, fence int64, templateID string, src io.Reader, sizeBytes int64) error {
	if c == nil || c.heartbeat == nil || !catalog.ValidUUID(jobID) || fence <= 0 || !catalog.ValidUUID(templateID) || src == nil || sizeBytes <= 0 {
		return errors.New("invalid template export upload request")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return errors.New("invalid template export upload request")
	}
	streamClient := *httpClient
	streamClient.Timeout = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.heartbeat.baseURL()+"/api/agent/v1/templates/"+strings.ToLower(templateID)+"/upload", src)
	if err != nil {
		return err
	}
	req.ContentLength = sizeBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-LatticeVE-Job-ID", strings.ToLower(jobID))
	req.Header.Set("X-LatticeVE-Fencing-Token", strconv.FormatInt(fence, 10))
	resp, err := streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("upload exported template returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (c *TaskClient) postTaskAction(ctx context.Context, path string, payload any) error {
	if c == nil || c.heartbeat == nil {
		return errors.New("task client is not configured")
	}
	httpClient := c.heartbeat.httpClient()
	if httpClient == nil {
		return errors.New("task client is not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.heartbeat.baseURL()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("task endpoint %s returned HTTP %d", path, resp.StatusCode)
	}
	return nil
}

type TaskStore interface {
	Claim(context.Context, time.Duration) (catalog.HostVMTask, bool, error)
	Renew(context.Context, string, int64, time.Duration) error
	Complete(context.Context, string, int64) error
	Fail(context.Context, string, int64, error, time.Duration) error
}

type TaskExecutor interface {
	Execute(context.Context, catalog.HostVMTask) error
}

func RunTaskLoop(ctx context.Context, store TaskStore, executor TaskExecutor, leaseDuration, pollInterval time.Duration, reportError func(error)) error {
	return RunTaskLoopWithMetrics(ctx, store, executor, leaseDuration, pollInterval, nil, reportError)
}

func RunTaskLoopWithMetrics(ctx context.Context, store TaskStore, executor TaskExecutor, leaseDuration, pollInterval time.Duration, metrics *telemetry.AgentMetrics, reportError func(error)) error {
	if store == nil || executor == nil || leaseDuration < 10*time.Second || pollInterval <= 0 {
		return errors.New("task loop requires store, executor, >=10s lease, and positive poll interval")
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	longPollEnabled := false
	if w, ok := store.(interface{ ClaimWaitDuration() time.Duration }); ok && w.ClaimWaitDuration() > 0 {
		longPollEnabled = true
	}
	for {
		attemptStart := time.Now()
		claimed, err := runTaskOnceWithMetrics(ctx, store, executor, leaseDuration, metrics)
		if err != nil && ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if claimed {
			continue
		}
		// Immediately re-poll after a clean long-poll 204, guarding against spin-loops
		// if talking to an older controller that ignores wait_seconds.
		if err == nil && longPollEnabled && time.Since(attemptStart) >= time.Second {
			pause := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				pause.Stop()
				return ctx.Err()
			case <-pause.C:
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func runTaskOnce(ctx context.Context, store TaskStore, executor TaskExecutor, leaseDuration time.Duration) (bool, error) {
	return runTaskOnceWithMetrics(ctx, store, executor, leaseDuration, nil)
}

func runTaskOnceWithMetrics(ctx context.Context, store TaskStore, executor TaskExecutor, leaseDuration time.Duration, metrics *telemetry.AgentMetrics) (bool, error) {
	tracer := otel.Tracer("latticeve/agent")
	claimTimeout := 10 * time.Second
	if w, ok := store.(interface{ ClaimWaitDuration() time.Duration }); ok && w.ClaimWaitDuration() > 0 {
		claimTimeout = w.ClaimWaitDuration() + 10*time.Second
	}
	claimCtx, claimCancel := context.WithTimeout(ctx, claimTimeout)
	claimCtx, claimSpan := tracer.Start(claimCtx, "hostagent.task.claim")
	task, ok, err := store.Claim(claimCtx, leaseDuration)
	if err != nil || !ok {
		claimCancel()
		claimSpan.End()
		return ok, err
	}
	start := time.Now()
	taskCtx, span := tracer.Start(trace.ContextWithSpan(ctx, claimSpan), "hostagent.task."+task.Action)
	claimCancel()
	claimSpan.End()
	span.SetAttributes(
		attribute.String("latticeve.job_id", task.JobID),
		attribute.String("latticeve.action", task.Action),
		attribute.String("latticeve.runtime", task.Runtime),
	)
	defer span.End()

	execCtx, cancel := context.WithCancel(taskCtx)
	defer cancel()
	renewDone := make(chan error, 1)
	go renewTaskWhileRunning(execCtx, cancel, store, task, leaseDuration, renewDone)
	var vmState string
	var backupResult *catalog.HostBackupResult
	var execErr error
	if withBackup, ok := executor.(interface {
		ExecuteWithBackupResult(context.Context, catalog.HostVMTask) (string, *catalog.HostBackupResult, error)
	}); ok {
		vmState, backupResult, execErr = withBackup.ExecuteWithBackupResult(execCtx, task)
	} else if withResult, ok := executor.(interface {
		ExecuteWithResult(context.Context, catalog.HostVMTask) (string, error)
	}); ok {
		vmState, execErr = withResult.ExecuteWithResult(execCtx, task)
	} else {
		execErr = executor.Execute(execCtx, task)
	}
	cancel()
	if metrics != nil {
		metrics.RecordTask(taskCtx, task.Action, task.Runtime, time.Since(start), execErr)
	}
	if execErr != nil {
		span.RecordError(execErr)
		span.SetStatus(codes.Error, execErr.Error())
	}
	if renewErr := <-renewDone; renewErr != nil {
		return true, fmt.Errorf("task lease renewal failed: %w", renewErr)
	}
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	reportCtx, reportCancel := context.WithTimeout(context.WithoutCancel(taskCtx), 10*time.Second)
	defer reportCancel()
	if execErr != nil {
		if err := store.Fail(reportCtx, task.JobID, task.FencingToken, execErr, 5*time.Second); err != nil {
			return true, fmt.Errorf("report task failure: %w", err)
		}
		return true, nil
	}
	if withBackup, ok := store.(interface {
		CompleteWithResult(context.Context, string, int64, string, *catalog.HostBackupResult) error
	}); ok && backupResult != nil {
		if err := withBackup.CompleteWithResult(reportCtx, task.JobID, task.FencingToken, vmState, backupResult); err != nil {
			return true, fmt.Errorf("complete task: %w", err)
		}
		return true, nil
	}
	if withState, ok := store.(interface {
		CompleteWithVMState(context.Context, string, int64, string) error
	}); ok && vmState != "" {
		if err := withState.CompleteWithVMState(reportCtx, task.JobID, task.FencingToken, vmState); err != nil {
			return true, fmt.Errorf("complete task: %w", err)
		}
		return true, nil
	}
	if err := store.Complete(reportCtx, task.JobID, task.FencingToken); err != nil {
		return true, fmt.Errorf("complete task: %w", err)
	}
	return true, nil
}

func renewTaskWhileRunning(ctx context.Context, cancel context.CancelFunc, store TaskStore, task catalog.HostVMTask, leaseDuration time.Duration, done chan<- error) {
	interval := leaseDuration / 3
	if interval < time.Second {
		interval = time.Second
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
			err := store.Renew(renewCtx, task.JobID, task.FencingToken, leaseDuration)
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
