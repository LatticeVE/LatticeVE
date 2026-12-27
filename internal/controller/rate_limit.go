package controller

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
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
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]rateWindow
	now     func() time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	if limit <= 0 {
		limit = authRateLimitPerMinute
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]rateWindow),
		now:     time.Now,
	}
}

func (l *ipRateLimiter) allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= rateLimiterMaxEntries {
		for key, entry := range l.entries {
			if !now.Before(entry.reset) {
				delete(l.entries, key)
			}
		}
	}
	entry, ok := l.entries[ip]
	if !ok && len(l.entries) >= rateLimiterMaxEntries {
		return false, l.window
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
		allowed, retryAfter := l.allow(requestPeerIP(r))
		if !allowed {
			seconds := int((retryAfter + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeProblem(w, "too many authentication requests; retry later", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func requestPeerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
