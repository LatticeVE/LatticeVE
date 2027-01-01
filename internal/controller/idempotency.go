package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	defaultIdempotencyTTL = 24 * time.Hour
	maxIdempotencyBody    = 1 << 20 // 1 MiB
)

// IdempotencyStore persists optional API Idempotency-Key reservations and
// successful responses so duplicate POSTs can safely replay without side effects.
type IdempotencyStore interface {
	ReserveAPIIdempotencyKey(ctx context.Context, scopeKey, key string, requestHash []byte, ttl time.Duration) (catalog.APIIdempotencyRecord, bool, error)
	CompleteAPIIdempotencyKey(ctx context.Context, scopeKey, key string, statusCode int, responseBody []byte) error
	ReleaseAPIIdempotencyKey(ctx context.Context, scopeKey, key string) error
}

func validIdempotencyKeyHeader(key string) bool {
	if !utf8.ValidString(key) || strings.TrimSpace(key) == "" || len([]rune(key)) > 200 {
		return false
	}
	for _, r := range key {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

type idempotencyCaptureWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (w *idempotencyCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *idempotencyCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.buf.Len() < maxIdempotencyBody {
		rem := maxIdempotencyBody - w.buf.Len()
		if len(p) <= rem {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:rem])
		}
	}
	return w.ResponseWriter.Write(p)
}

func withOptionalIdempotency(store IdempotencyStore, next func(http.ResponseWriter, *http.Request, authn.Principal)) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			next(w, r, actor)
			return
		}
		if !validIdempotencyKeyHeader(key) {
			writeProblem(w, "Idempotency-Key must be 1-200 printable UTF-8 characters", http.StatusBadRequest)
			return
		}
		if store == nil {
			next(w, r, actor)
			return
		}
		var body []byte
		if r.Body != nil {
			limited := io.LimitReader(r.Body, maxIdempotencyBody+1)
			var err error
			body, err = io.ReadAll(limited)
			_ = r.Body.Close()
			if err != nil {
				writeProblem(w, "failed to read request body", http.StatusBadRequest)
				return
			}
			if len(body) > maxIdempotencyBody {
				writeProblem(w, "request body exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		sum := sha256.Sum256(body)
		scopeKey := r.Method + ":" + r.URL.Path + ":" + actor.Issuer + ":" + actor.Subject
		rec, exists, err := store.ReserveAPIIdempotencyKey(r.Context(), scopeKey, key, sum[:], defaultIdempotencyTTL)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "request with this Idempotency-Key conflicted; please retry", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "idempotency store unavailable", http.StatusInternalServerError)
			return
		}
		if exists {
			if !bytes.Equal(rec.RequestHash, sum[:]) {
				writeProblem(w, "Idempotency-Key was already used with a different request payload", http.StatusConflict)
				return
			}
			if !rec.Completed {
				writeProblem(w, "request with this Idempotency-Key is already in progress", http.StatusConflict)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotency-Replayed", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}

		capW := &idempotencyCaptureWriter{ResponseWriter: w}
		committed := false
		defer func() {
			if !committed {
				relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = store.ReleaseAPIIdempotencyKey(relCtx, scopeKey, key)
				cancel()
			}
		}()

		next(capW, r, actor)
		status := capW.status
		if status == 0 {
			status = http.StatusOK
		}
		if status >= 200 && status < 300 {
			committed = true
			compCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = store.CompleteAPIIdempotencyKey(compCtx, scopeKey, key, status, capW.buf.Bytes())
			cancel()
		}
	}
}
