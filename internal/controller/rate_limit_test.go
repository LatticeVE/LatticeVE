package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
)

func TestIPRateLimiterBoundsAuthRequests(t *testing.T) {
	limiter := newIPRateLimiter(2, time.Minute)
	now := time.Unix(1_700_000_000, 0)
	limiter.now = func() time.Time { return now }
	handler := limiter.wrap(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	request := func(remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = remoteAddr
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := request("192.0.2.10:1000"); w.Code != http.StatusNoContent {
		t.Fatalf("first request status = %d", w.Code)
	}
	if w := request("192.0.2.10:1001"); w.Code != http.StatusNoContent {
		t.Fatalf("second request status = %d", w.Code)
	}
	if w := request("192.0.2.10:1002"); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("limited request status=%d retry=%q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := request("192.0.2.11:1000"); w.Code != http.StatusNoContent {
		t.Fatalf("independent IP status = %d", w.Code)
	}
	now = now.Add(time.Minute)
	if w := request("192.0.2.10:1003"); w.Code != http.StatusNoContent {
		t.Fatalf("post-window request status = %d", w.Code)
	}
}

func TestIPRateLimiterSaturationDoesNotRejectNewClients(t *testing.T) {
	limiter := newIPRateLimiter(1, time.Minute)
	limiter.maxEntries = 2
	now := time.Unix(1_700_000_000, 0)
	limiter.now = func() time.Time { return now }
	handler := limiter.wrap(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	request := func(remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = remoteAddr
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := request("192.0.2.20:1000"); w.Code != http.StatusNoContent {
		t.Fatalf("client A first request status = %d", w.Code)
	}
	if w := request("192.0.2.21:1000"); w.Code != http.StatusNoContent {
		t.Fatalf("client B first request status = %d", w.Code)
	}
	// Table is now saturated; a new client must still get its own window.
	if w := request("192.0.2.22:1000"); w.Code != http.StatusNoContent {
		t.Fatalf("new client denied at saturation: status = %d", w.Code)
	}
	if len(limiter.entries) > limiter.maxEntries {
		t.Fatalf("rate limiter grew beyond bound: %d", len(limiter.entries))
	}
}

func TestIPRateLimiterPurgesExpiredEntries(t *testing.T) {
	limiter := newIPRateLimiter(1, time.Minute)
	limiter.maxEntries = 2
	now := time.Unix(1_700_000_000, 0)
	limiter.now = func() time.Time { return now }
	if allowed, _ := limiter.allow("192.0.2.30"); !allowed {
		t.Fatal("client A denied")
	}
	if allowed, _ := limiter.allow("192.0.2.31"); !allowed {
		t.Fatal("client B denied")
	}
	now = now.Add(2 * time.Minute)
	if allowed, _ := limiter.allow("192.0.2.32"); !allowed {
		t.Fatal("new client denied after expiry")
	}
	if len(limiter.entries) != 1 {
		t.Fatalf("expired entries not purged: %d", len(limiter.entries))
	}
}

type failingRateLimitStore struct {
	cache.Store
}

func (failingRateLimitStore) AllowFixedWindow(context.Context, string, int, time.Duration) (bool, time.Duration, error) {
	return false, 0, errors.New("valkey down")
}

func TestSharedIPRateLimiterAndFailOpenFallback(t *testing.T) {
	shared := cache.NewMemoryStore()
	defer shared.Close()
	limA := newSharedIPRateLimiter(shared, "auth", 2, time.Minute)
	limB := newSharedIPRateLimiter(shared, "auth", 2, time.Minute)

	if ok, _ := limA.allowContext(context.Background(), "192.0.2.50"); !ok {
		t.Fatal("replica A request 1 denied")
	}
	if ok, _ := limB.allowContext(context.Background(), "192.0.2.50"); !ok {
		t.Fatal("replica B request 2 denied")
	}
	if ok, retry := limA.allowContext(context.Background(), "192.0.2.50"); ok || retry <= 0 {
		t.Fatalf("shared limit not enforced: ok=%t retry=%s", ok, retry)
	}

	// Fail open to local memory when shared store errors.
	degraded := newSharedIPRateLimiter(failingRateLimitStore{Store: shared}, "auth", 1, time.Minute)
	if ok, _ := degraded.allowContext(context.Background(), "192.0.2.51"); !ok {
		t.Fatal("fallback request 1 denied")
	}
	if ok, _ := degraded.allowContext(context.Background(), "192.0.2.51"); ok {
		t.Fatal("fallback local limit not enforced")
	}
}
