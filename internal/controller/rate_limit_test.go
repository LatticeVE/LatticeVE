package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
