package cache

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	memoryMaxEntries     = 4096
	memorySubBufferSize  = 16
)

type memoryKVEntry struct {
	value     []byte
	expiresAt time.Time
}

type memoryWindowEntry struct {
	count int
	reset time.Time
}

type memorySub struct {
	store    *MemoryStore
	channels []string
	ch       chan string
	once     sync.Once
}

func (s *memorySub) Channel() <-chan string {
	return s.ch
}

func (s *memorySub) Close() error {
	s.once.Do(func() {
		s.store.removeSub(s)
		close(s.ch)
	})
	return nil
}

// MemoryStore is a bounded, concurrency-safe in-process implementation of Store
// used when no external Valkey instance is configured.
type MemoryStore struct {
	now        func() time.Time
	maxEntries int

	mu      sync.Mutex
	kv      map[string]memoryKVEntry
	windows map[string]memoryWindowEntry
	subs    map[string]map[*memorySub]struct{}
	closed  bool
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		now:        time.Now,
		maxEntries: memoryMaxEntries,
		kv:         make(map[string]memoryKVEntry),
		windows:    make(map[string]memoryWindowEntry),
		subs:       make(map[string]map[*memorySub]struct{}),
	}
}

func (m *MemoryStore) nowFn() time.Time {
	if m != nil && m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *MemoryStore) maxCap() int {
	if m != nil && m.maxEntries > 0 {
		return m.maxEntries
	}
	return memoryMaxEntries
}

func (m *MemoryStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	if m == nil {
		return nil, false, nil
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.kv[key]
	if !ok {
		return nil, false, nil
	}
	if !now.Before(entry.expiresAt) {
		delete(m.kv, key)
		return nil, false, nil
	}
	out := make([]byte, len(entry.value))
	copy(out, entry.value)
	return out, true, nil
}

func (m *MemoryStore) MGet(_ context.Context, keys ...string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	if m == nil || len(keys) == 0 {
		return out, nil
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range keys {
		entry, ok := m.kv[key]
		if !ok {
			continue
		}
		if !now.Before(entry.expiresAt) {
			delete(m.kv, key)
			continue
		}
		cp := make([]byte, len(entry.value))
		copy(cp, entry.value)
		out[key] = cp
	}
	return out, nil
}

func (m *MemoryStore) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if m == nil {
		return nil
	}
	if ttl <= 0 {
		return errors.New("cache TTL must be positive")
	}
	now := m.nowFn()
	cp := make([]byte, len(value))
	copy(cp, value)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictIfFullLocked(key, now)
	m.kv[key] = memoryKVEntry{value: cp, expiresAt: now.Add(ttl)}
	return nil
}

func (m *MemoryStore) SetMulti(_ context.Context, entries map[string][]byte, ttl time.Duration) error {
	if m == nil || len(entries) == 0 {
		return nil
	}
	if ttl <= 0 {
		return errors.New("cache TTL must be positive")
	}
	now := m.nowFn()
	exp := now.Add(ttl)
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, value := range entries {
		m.evictIfFullLocked(key, now)
		cp := make([]byte, len(value))
		copy(cp, value)
		m.kv[key] = memoryKVEntry{value: cp, expiresAt: exp}
	}
	return nil
}

func (m *MemoryStore) evictIfFullLocked(key string, now time.Time) {
	if _, exists := m.kv[key]; exists || len(m.kv) < m.maxCap() {
		return
	}
	var oldestKey string
	var oldestExp time.Time
	first := true
	for k, v := range m.kv {
		if !now.Before(v.expiresAt) {
			delete(m.kv, k)
			continue
		}
		if first || v.expiresAt.Before(oldestExp) {
			oldestKey, oldestExp, first = k, v.expiresAt, false
		}
	}
	if len(m.kv) >= m.maxCap() && !first {
		delete(m.kv, oldestKey)
	}
}

func (m *MemoryStore) Delete(_ context.Context, keys ...string) error {
	if m == nil || len(keys) == 0 {
		return nil
	}
	m.mu.Lock()
	for _, k := range keys {
		delete(m.kv, k)
	}
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) AllowFixedWindow(_ context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if m == nil {
		return true, 0, nil
	}
	if limit <= 0 || window <= 0 {
		return false, window, errors.New("rate limit and window must be positive")
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.windows[key]
	if !ok && len(m.windows) >= m.maxCap() {
		var oldestKey string
		var oldestReset time.Time
		first := true
		for k, v := range m.windows {
			if !now.Before(v.reset) {
				delete(m.windows, k)
				continue
			}
			if first || v.reset.Before(oldestReset) {
				oldestKey, oldestReset, first = k, v.reset, false
			}
		}
		if len(m.windows) >= m.maxCap() && !first {
			delete(m.windows, oldestKey)
		}
	}
	if !ok || !now.Before(entry.reset) {
		entry = memoryWindowEntry{reset: now.Add(window)}
	}
	if entry.count >= limit {
		m.windows[key] = entry
		return false, entry.reset.Sub(now), nil
	}
	entry.count++
	m.windows[key] = entry
	return true, 0, nil
}

func (m *MemoryStore) Publish(_ context.Context, channel string, payload string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("cache store is closed")
	}
	targets := m.subs[channel]
	for sub := range targets {
		select {
		case sub.ch <- payload:
		default:
		}
	}
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) Subscribe(_ context.Context, channels ...string) (Subscription, error) {
	if m == nil {
		return nil, errors.New("cache store is nil")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("cache store is closed")
	}
	sub := &memorySub{
		store:    m,
		channels: append([]string(nil), channels...),
		ch:       make(chan string, memorySubBufferSize),
	}
	for _, ch := range sub.channels {
		if m.subs[ch] == nil {
			m.subs[ch] = make(map[*memorySub]struct{})
		}
		m.subs[ch][sub] = struct{}{}
	}
	return sub, nil
}

func (m *MemoryStore) removeSub(sub *memorySub) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ch := range sub.channels {
		if set := m.subs[ch]; set != nil {
			delete(set, sub)
			if len(set) == 0 {
				delete(m.subs, ch)
			}
		}
	}
}

func (m *MemoryStore) Ping(context.Context) error { return nil }
func (m *MemoryStore) Backend() string            { return "memory" }

func (m *MemoryStore) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	var toClose []*memorySub
	seen := make(map[*memorySub]struct{})
	for _, set := range m.subs {
		for sub := range set {
			if _, ok := seen[sub]; !ok {
				seen[sub] = struct{}{}
				toClose = append(toClose, sub)
			}
		}
	}
	m.subs = make(map[string]map[*memorySub]struct{})
	m.mu.Unlock()
	for _, sub := range toClose {
		sub.once.Do(func() {
			close(sub.ch)
		})
	}
	return nil
}
