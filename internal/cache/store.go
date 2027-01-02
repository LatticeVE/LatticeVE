package cache

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

const DefaultValkeyPrefix = "lve:"

// Subscription represents an active Pub/Sub subscription backed by either
// in-process memory or Valkey.
type Subscription interface {
	Channel() <-chan string
	Close() error
}

// Store abstracts optional shared caching, distributed fixed-window rate
// limiting, and Pub/Sub wakeups. When LATTICEVE_VALKEY_URL is unset,
// OpenFromEnv returns a bounded in-process MemoryStore.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	MGet(ctx context.Context, keys ...string) (map[string][]byte, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	SetMulti(ctx context.Context, entries map[string][]byte, ttl time.Duration) error
	Delete(ctx context.Context, keys ...string) error
	AllowFixedWindow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
	Publish(ctx context.Context, channel string, payload string) error
	Subscribe(ctx context.Context, channels ...string) (Subscription, error)
	Ping(ctx context.Context) error
	Backend() string
	Close() error
}

func validatePrefix(prefix string) (string, error) {
	if prefix == "" {
		return DefaultValkeyPrefix, nil
	}
	if len(prefix) > 32 {
		return "", fmt.Errorf("LATTICEVE_VALKEY_PREFIX must be at most 32 ASCII characters")
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("LATTICEVE_VALKEY_PREFIX contains invalid character %q", c)
		}
	}
	return prefix, nil
}

// OpenFromEnv returns a Valkey-backed Store when LATTICEVE_VALKEY_URL is set,
// or a bounded in-process MemoryStore otherwise.
func OpenFromEnv(ctx context.Context, envLookup func(string) string) (Store, error) {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	rawURL := strings.TrimSpace(envLookup("LATTICEVE_VALKEY_URL"))
	if rawURL == "" {
		return NewMemoryStore(), nil
	}
	prefix, err := validatePrefix(strings.TrimSpace(envLookup("LATTICEVE_VALKEY_PREFIX")))
	if err != nil {
		return nil, err
	}
	caFile := strings.TrimSpace(envLookup("LATTICEVE_VALKEY_CA_FILE"))
	store, err := NewValkeyStore(ctx, ValkeyConfig{
		URL:    rawURL,
		CAFile: caFile,
		Prefix: prefix,
	})
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := store.Ping(pingCtx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("valkey ping failed: %w", err)
	}
	return store, nil
}
