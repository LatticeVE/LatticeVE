package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestUIHandler(t *testing.T) {
	assets := fstest.MapFS{
		"index.html":                    {Data: []byte("<!doctype html><html><body>LatticeVE</body></html>")},
		"mark.svg":                      {Data: []byte("<svg></svg>")},
		"_app/immutable/entry/start.js": {Data: []byte("console.log('ok');")},
	}
	h := HandlerWithOptions(HandlerOptions{
		Ready: func(context.Context) error { return nil },
		UI:    assets,
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET / Content-Type=%q want text/html", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("GET / Cache-Control=%q want no-cache", cc)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}

	req = httptest.NewRequest(http.MethodGet, "/_app/immutable/entry/start.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("GET immutable asset status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	req = httptest.NewRequest(http.MethodGet, "/mark.svg", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mark.svg status=%d want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST / status=%d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	for _, reserved := range []string{"/api/v1/unknown", "/auth/unknown"} {
		req = httptest.NewRequest(http.MethodGet, reserved, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status=%d want 404", reserved, rec.Code)
		}
	}

	for _, okPath := range []struct {
		path string
		code int
	}{
		{"/healthz", http.StatusNoContent},
		{"/readyz", http.StatusNoContent},
		{"/auth/providers", http.StatusOK},
	} {
		req = httptest.NewRequest(http.MethodGet, okPath.path, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != okPath.code {
			t.Fatalf("GET %s status=%d want %d", okPath.path, rec.Code, okPath.code)
		}
	}
}
