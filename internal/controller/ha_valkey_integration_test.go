package controller

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
)

func TestControllerHAValkeyIntegration(t *testing.T) {
	valkeyURL := os.Getenv("LATTICEVE_TEST_VALKEY_URL")
	if valkeyURL == "" {
		t.Skip("LATTICEVE_TEST_VALKEY_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	prefix := fmt.Sprintf("lvetest-ha-%d:", time.Now().UnixNano())
	storeA, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: prefix})
	if err != nil {
		t.Fatalf("NewValkeyStore storeA: %v", err)
	}
	defer storeA.Close()
	storeB, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: prefix})
	if err != nil {
		t.Fatalf("NewValkeyStore storeB: %v", err)
	}
	defer storeB.Close()

	t.Run("distributed_rate_limit_across_replicas", func(t *testing.T) {
		limA := newSharedIPRateLimiter(storeA, "auth", 4, 10*time.Second)
		limB := newSharedIPRateLimiter(storeB, "auth", 4, 10*time.Second)
		okHandler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
		hA := limA.wrap(okHandler)
		hB := limB.wrap(okHandler)

		call := func(h http.HandlerFunc) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/auth/local-login", nil)
			req.RemoteAddr = "198.51.100.77:54321"
			w := httptest.NewRecorder()
			h(w, req)
			return w
		}

		for i := 0; i < 2; i++ {
			if w := call(hA); w.Code != http.StatusOK {
				t.Fatalf("replica A req %d status=%d want=200", i+1, w.Code)
			}
			if w := call(hB); w.Code != http.StatusOK {
				t.Fatalf("replica B req %d status=%d want=200", i+1, w.Code)
			}
		}
		if w := call(hA); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("replica A req 5 status=%d Retry-After=%q want=429", w.Code, w.Header().Get("Retry-After"))
		}
		if w := call(hB); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("replica B req 6 status=%d Retry-After=%q want=429", w.Code, w.Header().Get("Retry-After"))
		}
	})

	t.Run("cross_replica_long_poll_task_claim_wakeup", func(t *testing.T) {
		hostID := "00000000-0000-4000-8000-000000000077"
		notifierA := NewTaskNotifier(ctx, storeA)
		defer notifierA.Close()
		notifierB := NewTaskNotifier(ctx, storeB)
		defer notifierB.Close()

		tasks := &stubClaimHostTasks{}
		handlerB := claimHostVMTask(tasks, notifierB)

		// Give notifierB's Valkey Pub/Sub subscription a moment to attach.
		time.Sleep(150 * time.Millisecond)

		done := make(chan *httptest.ResponseRecorder, 1)
		start := time.Now()
		go func() {
			w := httptest.NewRecorder()
			handlerB.ServeHTTP(w, newTestHostClaimRequest(hostID, `{"lease_seconds":60,"wait_seconds":5}`))
			done <- w
		}()

		time.Sleep(60 * time.Millisecond)
		tasks.enqueue(catalog.HostVMTask{
			JobID:        "00000000-0000-4000-8000-000000000088",
			Action:       "start",
			FencingToken: 1,
		})
		retry := time.NewTicker(100 * time.Millisecond)
		defer retry.Stop()
		timeout := time.After(2 * time.Second)
		for {
			notifierA.Notify(hostID)
			select {
			case w := <-done:
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "00000000-0000-4000-8000-000000000088") {
					t.Fatalf("cross-replica wakeup status=%d body=%s", w.Code, w.Body.String())
				}
				if elapsed := time.Since(start); elapsed >= 2*time.Second {
					t.Fatalf("cross-replica wakeup took too long: %s", elapsed)
				}
				return
			case <-timeout:
				t.Fatal("timed out waiting for replica A -> Valkey -> replica B long-poll task wakeup")
			case <-retry.C:
			}
		}
	})
}
