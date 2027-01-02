package cache

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestMemoryStoreKVTTLAndEviction(t *testing.T) {
	m := NewMemoryStore()
	m.maxEntries = 2
	now := time.Date(2027, 1, 2, 7, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	if err := m.Set(context.Background(), "k1", []byte("v1"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	got, ok, err := m.Get(context.Background(), "k1")
	if err != nil || !ok || !bytes.Equal(got, []byte("v1")) {
		t.Fatalf("Get(k1) = (%q, %t, %v)", got, ok, err)
	}
	// Mutating returned slice must not corrupt stored value.
	got[0] = 'X'
	got2, ok, _ := m.Get(context.Background(), "k1")
	if !ok || !bytes.Equal(got2, []byte("v1")) {
		t.Fatalf("stored value was mutated: %q", got2)
	}

	if err := m.Set(context.Background(), "k2", []byte("v2"), 20*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(context.Background(), "k3", []byte("v3"), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := m.Get(context.Background(), "k1"); ok {
		t.Fatal("expected oldest entry k1 to be evicted")
	}

	now = now.Add(25 * time.Second)
	if _, ok, _ := m.Get(context.Background(), "k2"); ok {
		t.Fatal("expected k2 to expire")
	}
	if _, ok, _ := m.Get(context.Background(), "k3"); !ok {
		t.Fatal("expected k3 to remain valid")
	}
	if err := m.Delete(context.Background(), "k3"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := m.Get(context.Background(), "k3"); ok {
		t.Fatal("expected k3 to be deleted")
	}
}

func TestMemoryStoreFixedWindowAndPubSub(t *testing.T) {
	m := NewMemoryStore()
	now := time.Date(2027, 1, 2, 7, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	if ok, _, err := m.AllowFixedWindow(context.Background(), "rl:ip1", 2, time.Minute); err != nil || !ok {
		t.Fatalf("first allow failed: ok=%t err=%v", ok, err)
	}
	if ok, _, err := m.AllowFixedWindow(context.Background(), "rl:ip1", 2, time.Minute); err != nil || !ok {
		t.Fatalf("second allow failed: ok=%t err=%v", ok, err)
	}
	if ok, retry, err := m.AllowFixedWindow(context.Background(), "rl:ip1", 2, time.Minute); err != nil || ok || retry <= 0 {
		t.Fatalf("third allow should reject: ok=%t retry=%s err=%v", ok, retry, err)
	}
	now = now.Add(time.Minute)
	if ok, _, err := m.AllowFixedWindow(context.Background(), "rl:ip1", 2, time.Minute); err != nil || !ok {
		t.Fatalf("post-window allow failed: ok=%t err=%v", ok, err)
	}

	sub, err := m.Subscribe(context.Background(), "tasks:any", "tasks:host:h1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	if err := m.Publish(context.Background(), "tasks:host:h1", "wake"); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-sub.Channel():
		if msg != "wake" {
			t.Fatalf("msg = %q, want wake", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pubsub message")
	}
	if err := sub.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryStoreMGetAndSetMulti(t *testing.T) {
	m := NewMemoryStore()
	now := time.Date(2027, 1, 2, 7, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	gotEmpty, err := m.MGet(context.Background())
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty MGet = (%v, %v)", gotEmpty, err)
	}
	if err := m.SetMulti(context.Background(), nil, time.Minute); err != nil {
		t.Fatalf("empty SetMulti: %v", err)
	}
	if err := m.SetMulti(context.Background(), map[string][]byte{"a": []byte("1")}, 0); err == nil {
		t.Fatal("expected error for non-positive TTL in SetMulti")
	}

	input := map[string][]byte{"a": []byte("1"), "b": []byte("2")}
	if err := m.SetMulti(context.Background(), input, 10*time.Second); err != nil {
		t.Fatalf("SetMulti: %v", err)
	}
	input["a"][0] = 'X'

	got, err := m.MGet(context.Background(), "a", "b", "missing")
	if err != nil {
		t.Fatalf("MGet: %v", err)
	}
	if len(got) != 2 || !bytes.Equal(got["a"], []byte("1")) || !bytes.Equal(got["b"], []byte("2")) {
		t.Fatalf("MGet = %v", got)
	}
	got["b"][0] = 'Y'
	got2, err := m.MGet(context.Background(), "b")
	if err != nil || !bytes.Equal(got2["b"], []byte("2")) {
		t.Fatalf("MGet defensive copy failed: %v %v", got2, err)
	}

	now = now.Add(15 * time.Second)
	gotExpired, err := m.MGet(context.Background(), "a", "b")
	if err != nil || len(gotExpired) != 0 {
		t.Fatalf("expired MGet = (%v, %v)", gotExpired, err)
	}
}
