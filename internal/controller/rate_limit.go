package controller

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
)

const (
	authRateLimitPerMinute = 60
	rateLimiterMaxEntries  = 4096
)

type rateWindow struct {
	count int
	reset time.Time
}

// ipRateLimiter is a process-local fixed-window limiter keyed by the direct
// peer IP. It protects unauthenticated authentication and enrollment endpoints
// without trusting forwarded headers.
type ipRateLimiter struct {
	mu         sync.Mutex
	store      cache.Store
	scope      string
	limit      int
	window     time.Duration
	maxEntries int
	entries    map[string]rateWindow
	now        func() time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	return newSharedIPRateLimiter(nil, "", limit, window)
}

func newSharedIPRateLimiter(store cache.Store, scope string, limit int, window time.Duration) *ipRateLimiter {
	if limit <= 0 {
		limit = authRateLimitPerMinute
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipRateLimiter{
		store:      store,
		scope:      scope,
		limit:      limit,
		window:     window,
		maxEntries: rateLimiterMaxEntries,
		entries:    make(map[string]rateWindow),
		now:        time.Now,
	}
}

func (l *ipRateLimiter) allowContext(ctx context.Context, ip string) (bool, time.Duration) {
	if l.store != nil {
		limitCtx, cancel := context.WithTimeout(ctx, time.Second)
		allowed, retryAfter, err := l.store.AllowFixedWindow(limitCtx, "rl:"+l.scope+":"+ip, l.limit, l.window)
		cancel()
		if err == nil {
			return allowed, retryAfter
		}
	}
	return l.allow(ip)
}

func (l *ipRateLimiter) allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	maxEntries := l.maxEntries
	if maxEntries <= 0 {
		maxEntries = rateLimiterMaxEntries
	}
	entry, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= maxEntries {
			var oldestKey string
			var oldestReset time.Time
			first := true
			for key, existing := range l.entries {
				if !now.Before(existing.reset) {
					delete(l.entries, key)
					continue
				}
				if first || existing.reset.Before(oldestReset) {
					oldestKey, oldestReset, first = key, existing.reset, false
				}
			}
			if len(l.entries) >= maxEntries && !first {
				delete(l.entries, oldestKey)
			}
		}
	}
	if !ok || !now.Before(entry.reset) {
		entry = rateWindow{reset: now.Add(l.window)}
	}
	if entry.count >= l.limit {
		l.entries[ip] = entry
		return false, entry.reset.Sub(now)
	}
	entry.count++
	l.entries[ip] = entry
	return true, 0
}

func (l *ipRateLimiter) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		allowed, retryAfter := l.allowContext(r.Context(), requestPeerIP(r))
		if !allowed {
			seconds := int((retryAfter + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeProblem(w, "too many requests; retry later", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func (l *ipRateLimiter) wrapHandler(next http.Handler) http.Handler {
	return l.wrap(next.ServeHTTP)
}

func requestPeerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
