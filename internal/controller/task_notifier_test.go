package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
)

type stubClaimHostTasks struct {
	mu    sync.Mutex
	calls int
	tasks []catalog.HostVMTask
}

func (s *stubClaimHostTasks) VerifyHostCertificate(context.Context, string, []byte) error {
	return nil
}

func (s *stubClaimHostTasks) HostCanDownloadTemplate(context.Context, string, []byte, string) error {
	return nil
}

func (s *stubClaimHostTasks) ClaimHostVMTask(context.Context, string, []byte, time.Duration) (catalog.HostVMTask, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if len(s.tasks) == 0 {
		return catalog.HostVMTask{}, false, nil
	}
	t := s.tasks[0]
	s.tasks = s.tasks[1:]
	return t, true, nil
}

func (s *stubClaimHostTasks) RenewHostVMTask(context.Context, string, []byte, string, int64, time.Duration) error {
	return nil
}

func (s *stubClaimHostTasks) CompleteHostVMTask(context.Context, string, []byte, string, int64) error {
	return nil
}

func (s *stubClaimHostTasks) FailHostVMTask(context.Context, string, []byte, string, int64, error, time.Duration) error {
	return nil
}

func (s *stubClaimHostTasks) enqueue(task catalog.HostVMTask) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tasks = append(s.tasks, task)
}

func newTestHostClaimRequest(hostID, body string) *http.Request {
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	leaf := &x509.Certificate{Raw: []byte("verified-certificate-" + hostID), URIs: []*url.URL{identity}}
	req := httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/claim", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	return req
}

func TestTaskNotifierHostAndWildcardAndUnregister(t *testing.T) {
	n := NewTaskNotifier(context.Background(), nil)
	defer n.Close()

	chA, unregA := n.Register("host-A")
	chB, unregB := n.Register("host-B")
	defer unregB()

	n.Notify("HOST-a")
	select {
	case <-chA:
	case <-time.After(time.Second):
		t.Fatal("expected host-A wakeup")
	}
	select {
	case <-chB:
		t.Fatal("did not expect host-B wakeup for host-A notify")
	default:
	}

	n.Notify("")
	select {
	case <-chA:
	case <-time.After(time.Second):
		t.Fatal("expected wildcard wakeup for host-A")
	}
	select {
	case <-chB:
	case <-time.After(time.Second):
		t.Fatal("expected wildcard wakeup for host-B")
	}

	unregA()
	unregA() // idempotent
	n.mu.Lock()
	_, exists := n.waiters["host-a"]
	n.mu.Unlock()
	if exists {
		t.Fatal("expected unregistered host-a entry to be cleaned up")
	}
}

func TestClaimHostVMTaskLongPollWakeupTimeoutAndValidation(t *testing.T) {
	hostID := "00000000-0000-4000-8000-000000000010"
	notifier := NewTaskNotifier(context.Background(), nil)
	defer notifier.Close()

	// Validation: wait_seconds out of range.
	tasks := &stubClaimHostTasks{}
	h := claimHostVMTask(tasks, notifier)
	for _, body := range []string{`{"lease_seconds":60,"wait_seconds":-1}`, `{"lease_seconds":60,"wait_seconds":26}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newTestHostClaimRequest(hostID, body))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%s status=%d want=400", body, w.Code)
		}
	}

	// Wakeup before timer fires.
	done := make(chan *httptest.ResponseRecorder, 1)
	start := time.Now()
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newTestHostClaimRequest(hostID, `{"lease_seconds":60,"wait_seconds":5}`))
		done <- w
	}()
	time.Sleep(50 * time.Millisecond)
	tasks.enqueue(catalog.HostVMTask{JobID: "00000000-0000-4000-8000-000000000099", Action: "start", FencingToken: 1})
	notifier.Notify(hostID)
	select {
	case w := <-done:
		elapsed := time.Since(start)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "00000000-0000-4000-8000-000000000099") {
			t.Fatalf("wakeup claim status=%d body=%s", w.Code, w.Body.String())
		}
		if elapsed >= time.Second {
			t.Fatalf("wakeup took too long: %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long-poll wakeup")
	}

	// Timeout returns 204.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newTestHostClaimRequest(hostID, `{"lease_seconds":60,"wait_seconds":1}`))
	if w.Code != http.StatusNoContent {
		t.Fatalf("timeout claim status=%d want=204", w.Code)
	}
}

func TestTaskNotifierValkeyPubSubIntegration(t *testing.T) {
	valkeyURL := os.Getenv("LATTICEVE_TEST_VALKEY_URL")
	if valkeyURL == "" {
		t.Skip("LATTICEVE_TEST_VALKEY_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s1, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: "lvetest-tn:"})
	if err != nil {
		t.Fatalf("NewValkeyStore s1: %v", err)
	}
	defer s1.Close()
	s2, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: "lvetest-tn:"})
	if err != nil {
		t.Fatalf("NewValkeyStore s2: %v", err)
	}
	defer s2.Close()

	n1 := NewTaskNotifier(ctx, s1)
	defer n1.Close()
	n2 := NewTaskNotifier(ctx, s2)
	defer n2.Close()

	ch, unreg := n2.Register("00000000-0000-4000-8000-000000000042")
	defer unreg()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n1.Notify("00000000-0000-4000-8000-000000000042")
		select {
		case <-ch:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("timed out waiting for cross-instance Valkey Pub/Sub task wakeup")
}

type reconnectTestSub struct {
	ch   chan string
	once sync.Once
}

func (s *reconnectTestSub) Channel() <-chan string { return s.ch }
func (s *reconnectTestSub) Close() error {
	s.once.Do(func() { close(s.ch) })
	return nil
}

type reconnectTestStore struct {
	cache.Store
	mu       sync.Mutex
	attempts int
	secondCh chan string
}

func (s *reconnectTestStore) Backend() string { return "valkey" }

func (s *reconnectTestStore) Subscribe(context.Context, ...string) (cache.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts++
	if s.attempts == 1 {
		sub := &reconnectTestSub{ch: make(chan string)}
		go func() {
			time.Sleep(20 * time.Millisecond)
			_ = sub.Close()
		}()
		return sub, nil
	}
	sub := &reconnectTestSub{ch: make(chan string, 4)}
	s.secondCh = sub.ch
	return sub, nil
}

func (s *reconnectTestStore) Publish(context.Context, string, string) error { return nil }

func (s *reconnectTestStore) sendSecond(msg string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secondCh == nil {
		return false
	}
	s.secondCh <- msg
	return true
}

func TestTaskNotifierReconnectsAndDrainsLongPoll(t *testing.T) {
	store := &reconnectTestStore{}
	n := NewTaskNotifier(context.Background(), store)
	defer n.Close()

	hostID := "00000000-0000-4000-8000-000000000055"
	wakeCh, unreg := n.Register(hostID)
	defer unreg()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if store.sendSecond(hostID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	select {
	case <-wakeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected TaskNotifier to reconnect and deliver wakeup on second subscription")
	}

	// Verify claimHostVMTask returns 204 immediately when notifier.Close() is called.
	tasks := &stubClaimHostTasks{}
	h := claimHostVMTask(tasks, n)
	done := make(chan *httptest.ResponseRecorder, 1)
	start := time.Now()
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newTestHostClaimRequest(hostID, `{"lease_seconds":60,"wait_seconds":10}`))
		done <- w
	}()
	time.Sleep(50 * time.Millisecond)
	n.Close()
	select {
	case w := <-done:
		if w.Code != http.StatusNoContent {
			t.Fatalf("drain claim status=%d want=204", w.Code)
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("drain took too long: %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long-poll drain on notifier.Close()")
	}
}
