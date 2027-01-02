package cache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

const fixedWindowLuaScript = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  return {c, tonumber(ARGV[1])}
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {c, ttl}
`

type ValkeyConfig struct {
	URL    string
	CAFile string
	Prefix string
}

type valkeySub struct {
	ch     chan string
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (s *valkeySub) Channel() <-chan string {
	return s.ch
}

func (s *valkeySub) Close() error {
	s.once.Do(func() {
		s.cancel()
		<-s.done
	})
	return nil
}

// ValkeyStore implements Store backed by Valkey (or Redis-compatible server)
// via github.com/valkey-io/valkey-go.
type ValkeyStore struct {
	client valkey.Client
	prefix string
}

func parseValkeyClientOption(cfg ValkeyConfig) (valkey.ClientOption, string, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return valkey.ClientOption{}, "", errors.New("valkey URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return valkey.ClientOption{}, "", fmt.Errorf("invalid valkey URL %q", rawURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	useTLS := false
	switch scheme {
	case "valkey":
		parsed.Scheme = "redis"
	case "valkeys":
		parsed.Scheme = "rediss"
		useTLS = true
	case "redis":
	case "rediss":
		useTLS = true
	default:
		return valkey.ClientOption{}, "", fmt.Errorf("unsupported valkey URL scheme %q (want valkey://, valkeys://, redis://, or rediss://)", parsed.Scheme)
	}
	prefix, err := validatePrefix(strings.TrimSpace(cfg.Prefix))
	if err != nil {
		return valkey.ClientOption{}, "", err
	}
	opt, err := valkey.ParseURL(parsed.String())
	if err != nil {
		return valkey.ClientOption{}, "", fmt.Errorf("parse valkey URL: %w", err)
	}
	opt.DisableCache = true
	if useTLS || strings.TrimSpace(cfg.CAFile) != "" {
		tlsCfg := opt.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if caFile := strings.TrimSpace(cfg.CAFile); caFile != "" {
			pemData, readErr := os.ReadFile(caFile)
			if readErr != nil {
				return valkey.ClientOption{}, "", fmt.Errorf("read LATTICEVE_VALKEY_CA_FILE: %w", readErr)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemData) {
				return valkey.ClientOption{}, "", errors.New("LATTICEVE_VALKEY_CA_FILE contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
		opt.TLSConfig = tlsCfg
	}
	return opt, prefix, nil
}

func NewValkeyStore(_ context.Context, cfg ValkeyConfig) (*ValkeyStore, error) {
	opt, prefix, err := parseValkeyClientOption(cfg)
	if err != nil {
		return nil, err
	}
	client, err := valkey.NewClient(opt)
	if err != nil {
		return nil, fmt.Errorf("connect valkey: %w", err)
	}
	return &ValkeyStore{client: client, prefix: prefix}, nil
}

func (v *ValkeyStore) key(k string) string {
	return v.prefix + k
}

func (v *ValkeyStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	res := v.client.Do(ctx, v.client.B().Get().Key(v.key(key)).Build())
	data, err := res.AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func (v *ValkeyStore) MGet(ctx context.Context, keys ...string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	if len(keys) == 0 {
		return out, nil
	}
	cmds := make([]valkey.Completed, len(keys))
	for i, k := range keys {
		cmds[i] = v.client.B().Get().Key(v.key(k)).Build()
	}
	results := v.client.DoMulti(ctx, cmds...)
	for i, res := range results {
		data, err := res.AsBytes()
		if err != nil {
			if valkey.IsValkeyNil(err) {
				continue
			}
			return nil, err
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		out[keys[i]] = cp
	}
	return out, nil
}

func (v *ValkeyStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("cache TTL must be positive")
	}
	ms := ttl.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return v.client.Do(ctx, v.client.B().Set().Key(v.key(key)).Value(string(value)).PxMilliseconds(ms).Build()).Error()
}

func (v *ValkeyStore) SetMulti(ctx context.Context, entries map[string][]byte, ttl time.Duration) error {
	if len(entries) == 0 {
		return nil
	}
	if ttl <= 0 {
		return errors.New("cache TTL must be positive")
	}
	ms := ttl.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	cmds := make([]valkey.Completed, 0, len(entries))
	for k, val := range entries {
		cmds = append(cmds, v.client.B().Set().Key(v.key(k)).Value(string(val)).PxMilliseconds(ms).Build())
	}
	results := v.client.DoMulti(ctx, cmds...)
	for _, res := range results {
		if err := res.Error(); err != nil {
			return err
		}
	}
	return nil
}

func (v *ValkeyStore) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	prefixed := make([]string, len(keys))
	for i, k := range keys {
		prefixed[i] = v.key(k)
	}
	return v.client.Do(ctx, v.client.B().Del().Key(prefixed...).Build()).Error()
}

func (v *ValkeyStore) AllowFixedWindow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if limit <= 0 || window <= 0 {
		return false, window, errors.New("rate limit and window must be positive")
	}
	ms := window.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	res, err := v.client.Do(ctx, v.client.B().Eval().Script(fixedWindowLuaScript).Numkeys(1).Key(v.key(key)).Arg(strconv.FormatInt(ms, 10)).Build()).AsIntSlice()
	if err != nil {
		return false, 0, err
	}
	if len(res) < 2 {
		return false, 0, errors.New("unexpected rate limit script reply")
	}
	count := int(res[0])
	ttlMs := res[1]
	if count > limit {
		if ttlMs < 1 {
			ttlMs = ms
		}
		return false, time.Duration(ttlMs) * time.Millisecond, nil
	}
	return true, 0, nil
}

func (v *ValkeyStore) Publish(ctx context.Context, channel string, payload string) error {
	return v.client.Do(ctx, v.client.B().Publish().Channel(v.key(channel)).Message(payload).Build()).Error()
}

func (v *ValkeyStore) Subscribe(ctx context.Context, channels ...string) (Subscription, error) {
	if len(channels) == 0 {
		return nil, errors.New("at least one channel is required")
	}
	prefixed := make([]string, len(channels))
	for i, ch := range channels {
		prefixed[i] = v.key(ch)
	}
	dedicate, release := v.client.Dedicate()
	subCtx, cancel := context.WithCancel(ctx)
	out := make(chan string, memorySubBufferSize)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(out)
		defer release()
		_ = dedicate.Receive(subCtx, dedicate.B().Subscribe().Channel(prefixed...).Build(), func(msg valkey.PubSubMessage) {
			select {
			case out <- msg.Message:
			default:
			}
		})
	}()
	return &valkeySub{ch: out, cancel: cancel, done: done}, nil
}

func (v *ValkeyStore) Ping(ctx context.Context) error {
	return v.client.Do(ctx, v.client.B().Ping().Build()).Error()
}

func (v *ValkeyStore) Backend() string { return "valkey" }

func (v *ValkeyStore) Close() error {
	v.client.Close()
	return nil
}
