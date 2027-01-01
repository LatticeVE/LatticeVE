package controller

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type memIdempotencyStore struct {
	mu      sync.Mutex
	records map[string]catalog.APIIdempotencyRecord
}

func newMemIdempotencyStore() *memIdempotencyStore {
	return &memIdempotencyStore{records: map[string]catalog.APIIdempotencyRecord{}}
}

func (s *memIdempotencyStore) ReserveAPIIdempotencyKey(_ context.Context, scopeKey, key string, hash []byte, _ time.Duration) (catalog.APIIdempotencyRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scopeKey + "\x00" + key
	if rec, ok := s.records[k]; ok {
		return rec, true, nil
	}
	s.records[k] = catalog.APIIdempotencyRecord{RequestHash: append([]byte(nil), hash...)}
	return catalog.APIIdempotencyRecord{}, false, nil
}

func (s *memIdempotencyStore) CompleteAPIIdempotencyKey(_ context.Context, scopeKey, key string, statusCode int, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scopeKey + "\x00" + key
	rec := s.records[k]
	rec.Completed = true
	rec.StatusCode = statusCode
	rec.ResponseBody = append([]byte(nil), body...)
	s.records[k] = rec
	return nil
}

func (s *memIdempotencyStore) ReleaseAPIIdempotencyKey(_ context.Context, scopeKey, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, scopeKey+"\x00"+key)
	return nil
}

func TestWithOptionalIdempotency(t *testing.T) {
	store := newMemIdempotencyStore()
	actor := authn.Principal{Issuer: "local", Subject: "admin"}
	calls := 0
	handler := withOptionalIdempotency(store, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		calls++
		if strings.Contains(r.URL.Path, "fail") {
			writeProblem(w, "bad input", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"call": calls})
	})

	// 1. Omitted header passes through without caching.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", strings.NewReader(`{"name":"v"}`))
		handler(rec, req, actor)
		if rec.Code != http.StatusCreated {
			t.Fatalf("omitted header status = %d", rec.Code)
		}
	}
	if calls != 2 {
		t.Fatalf("expected 2 calls without Idempotency-Key, got %d", calls)
	}

	// 2. Invalid key returns 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", strings.NewReader(`{"name":"v"}`))
	req.Header.Set("Idempotency-Key", "bad\nkey")
	handler(rec, req, actor)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid key status = %d, want 400", rec.Code)
	}

	// 3. First keyed request executes, second replays cached response.
	calls = 0
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", strings.NewReader(`{"name":"v1"}`))
	req1.Header.Set("Idempotency-Key", "idem-abc")
	handler(rec1, req1, actor)
	if rec1.Code != http.StatusCreated || calls != 1 || rec1.Header().Get("Idempotency-Replayed") != "" {
		t.Fatalf("first keyed request: code=%d calls=%d replayed=%q", rec1.Code, calls, rec1.Header().Get("Idempotency-Replayed"))
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", strings.NewReader(`{"name":"v1"}`))
	req2.Header.Set("Idempotency-Key", "idem-abc")
	handler(rec2, req2, actor)
	if rec2.Code != http.StatusCreated || calls != 1 || rec2.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(rec1.Body.Bytes(), rec2.Body.Bytes()) {
		t.Fatalf("replay mismatch: code=%d calls=%d replayed=%q body1=%s body2=%s", rec2.Code, calls, rec2.Header().Get("Idempotency-Replayed"), rec1.Body.String(), rec2.Body.String())
	}

	// 4. Same key with different payload returns 409.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", strings.NewReader(`{"name":"v2"}`))
	req3.Header.Set("Idempotency-Key", "idem-abc")
	handler(rec3, req3, actor)
	if rec3.Code != http.StatusConflict {
		t.Fatalf("different payload status = %d, want 409", rec3.Code)
	}

	// 5. In-flight key returns 409.
	_, _, _ = store.ReserveAPIIdempotencyKey(context.Background(), "POST:/api/v1/projects/p1/volumes:local:admin", "inflight", func() []byte {
		h := make([]byte, 32)
		return h
	}(), time.Minute)
	store.mu.Lock()
	// Set matching hash for empty body.
	emptyHash := [32]byte{0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55}
	store.records["POST:/api/v1/projects/p1/volumes:local:admin\x00inflight"] = catalog.APIIdempotencyRecord{RequestHash: emptyHash[:]}
	store.mu.Unlock()
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/volumes", nil)
	req4.Header.Set("Idempotency-Key", "inflight")
	handler(rec4, req4, actor)
	if rec4.Code != http.StatusConflict || !strings.Contains(rec4.Body.String(), "in progress") {
		t.Fatalf("in-flight status = %d body=%s, want 409 in progress", rec4.Code, rec4.Body.String())
	}

	// 6. 4xx response releases the key so caller can retry.
	rec5 := httptest.NewRecorder()
	req5 := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p1/fail", strings.NewReader(`{}`))
	req5.Header.Set("Idempotency-Key", "retry-me")
	handler(rec5, req5, actor)
	if rec5.Code != http.StatusBadRequest {
		t.Fatalf("failed request status = %d, want 400", rec5.Code)
	}
	store.mu.Lock()
	_, stillPresent := store.records["POST:/api/v1/projects/p1/fail:local:admin\x00retry-me"]
	store.mu.Unlock()
	if stillPresent {
		t.Fatal("expected failed request to release Idempotency-Key")
	}
}
