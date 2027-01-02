package cache

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"
)

func TestOpenFromEnvAndValkeyURLParsing(t *testing.T) {
	store, err := OpenFromEnv(context.Background(), func(string) string { return "" })
	if err != nil || store.Backend() != "memory" {
		t.Fatalf("empty env = (%v, %v), want memory", store, err)
	}
	_ = store.Close()

	if _, err := OpenFromEnv(context.Background(), func(k string) string {
		if k == "LATTICEVE_VALKEY_URL" {
			return "http://localhost:6379"
		}
		return ""
	}); err == nil {
		t.Fatal("expected unsupported scheme error")
	}

	if _, err := OpenFromEnv(context.Background(), func(k string) string {
		switch k {
		case "LATTICEVE_VALKEY_URL":
			return "valkey://localhost:6379/0"
		case "LATTICEVE_VALKEY_PREFIX":
			return "bad prefix!"
		}
		return ""
	}); err == nil {
		t.Fatal("expected invalid prefix error")
	}

	for _, tc := range []struct {
		url     string
		wantTLS bool
	}{
		{"valkey://127.0.0.1:6379/0", false},
		{"redis://127.0.0.1:6379/0", false},
		{"valkeys://127.0.0.1:6380/0", true},
		{"rediss://127.0.0.1:6380/0", true},
	} {
		opt, prefix, err := parseValkeyClientOption(ValkeyConfig{URL: tc.url})
		if err != nil {
			t.Fatalf("parseValkeyClientOption(%q): %v", tc.url, err)
		}
		if prefix != DefaultValkeyPrefix {
			t.Fatalf("prefix = %q, want %q", prefix, DefaultValkeyPrefix)
		}
		if !opt.DisableCache {
			t.Fatalf("expected DisableCache=true for %q", tc.url)
		}
		hasTLS := opt.TLSConfig != nil
		if hasTLS != tc.wantTLS {
			t.Fatalf("url=%q hasTLS=%t want=%t", tc.url, hasTLS, tc.wantTLS)
		}
		if tc.wantTLS && opt.TLSConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("expected TLS >= 1.2 for %q", tc.url)
		}
	}

	if _, _, err := parseValkeyClientOption(ValkeyConfig{
		URL:    "valkeys://127.0.0.1:6380/0",
		CAFile: "/nonexistent/valkey-ca.pem",
	}); err == nil {
		t.Fatal("expected missing CA file error")
	}
}

func TestValkeyStoreIntegration(t *testing.T) {
	url := os.Getenv("LATTICEVE_TEST_VALKEY_URL")
	if url == "" {
		t.Skip("LATTICEVE_TEST_VALKEY_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, err := NewValkeyStore(ctx, ValkeyConfig{URL: url, Prefix: "lvetest:"})
	if err != nil {
		t.Fatalf("NewValkeyStore: %v", err)
	}
	defer store.Close()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := store.Set(ctx, "k", []byte("hello"), 10*time.Second); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, ok, err := store.Get(ctx, "k")
	if err != nil || !ok || string(got) != "hello" {
		t.Fatalf("Get = (%q, %t, %v)", got, ok, err)
	}
	if err := store.SetMulti(ctx, map[string][]byte{"m1": []byte("v1"), "m2": []byte("v2")}, 10*time.Second); err != nil {
		t.Fatalf("SetMulti: %v", err)
	}
	mg, err := store.MGet(ctx, "m1", "m2", "missing")
	if err != nil || len(mg) != 2 || string(mg["m1"]) != "v1" || string(mg["m2"]) != "v2" {
		t.Fatalf("MGet = (%v, %v)", mg, err)
	}
	_ = store.Delete(ctx, "k", "m1", "m2")

	rlKey := "rl:integration"
	_ = store.Delete(ctx, rlKey)
	if ok, _, err := store.AllowFixedWindow(ctx, rlKey, 2, 10*time.Second); err != nil || !ok {
		t.Fatalf("AllowFixedWindow 1 = (%t, %v)", ok, err)
	}
	if ok, _, err := store.AllowFixedWindow(ctx, rlKey, 2, 10*time.Second); err != nil || !ok {
		t.Fatalf("AllowFixedWindow 2 = (%t, %v)", ok, err)
	}
	if ok, retry, err := store.AllowFixedWindow(ctx, rlKey, 2, 10*time.Second); err != nil || ok || retry <= 0 {
		t.Fatalf("AllowFixedWindow 3 = (%t, %s, %v), want reject with positive retryAfter", ok, retry, err)
	}
	_ = store.Delete(ctx, rlKey)

	sub, err := store.Subscribe(ctx, "integration:wakeup")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	deadline := time.Now().Add(5 * time.Second)
	for received := false; !received && time.Now().Before(deadline); {
		_ = store.Publish(ctx, "integration:wakeup", "ping")
		select {
		case msg := <-sub.Channel():
			if msg == "ping" {
				received = true
			}
		case <-time.After(100 * time.Millisecond):
		}
		if !received && time.Now().After(deadline) {
			t.Fatal("timed out waiting for Valkey Pub/Sub message")
		}
	}
}

func TestValkeyStoreSubscribeClosesOnDisconnectIntegration(t *testing.T) {
	rawURL := os.Getenv("LATTICEVE_TEST_VALKEY_URL")
	if rawURL == "" {
		t.Skip("LATTICEVE_TEST_VALKEY_URL not set")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		t.Fatalf("invalid LATTICEVE_TEST_VALKEY_URL %q: %v", rawURL, err)
	}
	upstreamAddr := parsed.Host

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer ln.Close()

	var connsMu sync.Mutex
	var conns []net.Conn
	closeProxy := func() {
		_ = ln.Close()
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		connsMu.Unlock()
	}
	defer closeProxy()

	go func() {
		for {
			clientConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			upstreamConn, dialErr := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
			if dialErr != nil {
				_ = clientConn.Close()
				return
			}
			connsMu.Lock()
			conns = append(conns, clientConn, upstreamConn)
			connsMu.Unlock()
			go func() {
				_, _ = io.Copy(upstreamConn, clientConn)
				_ = upstreamConn.Close()
			}()
			go func() {
				_, _ = io.Copy(clientConn, upstreamConn)
				_ = clientConn.Close()
			}()
		}
	}()

	proxyURL := *parsed
	proxyURL.Host = ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store, err := NewValkeyStore(ctx, ValkeyConfig{URL: proxyURL.String(), Prefix: "lvetest-disc:"})
	if err != nil {
		t.Fatalf("NewValkeyStore via proxy: %v", err)
	}
	defer store.Close()

	sub, err := store.Subscribe(ctx, "disconnect:test")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	deadline := time.Now().Add(5 * time.Second)
	for received := false; !received && time.Now().Before(deadline); {
		_ = store.Publish(ctx, "disconnect:test", "hello")
		select {
		case msg, ok := <-sub.Channel():
			if !ok {
				t.Fatal("subscription closed before initial message")
			}
			if msg == "hello" {
				received = true
			}
		case <-time.After(100 * time.Millisecond):
		}
		if !received && time.Now().After(deadline) {
			t.Fatal("timed out waiting for initial message through proxy")
		}
	}

	// Drop the TCP connection to simulate a Valkey restart.
	closeProxy()

	select {
	case _, ok := <-sub.Channel():
		if ok {
			// Drain any residual buffered message, then wait for close.
			select {
			case _, ok2 := <-sub.Channel():
				if ok2 {
					t.Fatal("expected subscription channel to close after disconnect")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for subscription channel close after disconnect")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for subscription channel close after disconnect")
	}
}
