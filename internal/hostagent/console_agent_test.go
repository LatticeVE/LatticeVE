package hostagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	agentConsoleTestHostID = "00000000-0000-4000-8000-000000000021"
	agentConsoleTestVMID   = "00000000-0000-4000-8000-000000000022"
)

func testConsoleHeartbeatClient(t *testing.T, server *httptest.Server) *HeartbeatClient {
	t.Helper()
	ca, _, _, _ := createTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}, URIs: mustHostURI(t, agentConsoleTestHostID)}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(agentConsoleTestHostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(issued.PEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, key)}))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := NewHeartbeatClient(server.URL, clientCert, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

type recordingConsoleConn struct {
	net.Conn
	closed chan struct{}
}

func (c *recordingConsoleConn) Close() error {
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return c.Conn.Close()
}

type fakeConsoleOpener struct {
	opened chan string
	closed chan struct{}
	err    error
	once   sync.Once
	mu     sync.Mutex
	server net.Conn
}

func newFakeConsoleOpener() *fakeConsoleOpener {
	return &fakeConsoleOpener{opened: make(chan string, 2), closed: make(chan struct{}, 2)}
}

func (o *fakeConsoleOpener) OpenConsole(_ context.Context, vmID string) (net.Conn, error) {
	if o.err != nil {
		return nil, o.err
	}
	o.once.Do(func() { o.opened <- vmID })
	server, client := net.Pipe()
	o.mu.Lock()
	o.server = server
	o.mu.Unlock()
	go func() {
		defer server.Close()
		if _, err := server.Write([]byte("RFB 003.008\n")); err != nil {
			return
		}
		buf := make([]byte, 1024)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				if _, werr := server.Write(append([]byte("echo:"), buf[:n]...)); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return &recordingConsoleConn{Conn: client, closed: o.closed}, nil
}

func (o *fakeConsoleOpener) cleanup() {
	o.mu.Lock()
	server := o.server
	o.mu.Unlock()
	if server != nil {
		_ = server.Close()
	}
}

func TestRunConsoleLoopRelaysDisplayAndReplacesIdleChannel(t *testing.T) {
	var connections atomic.Int32
	replacement := make(chan struct{})
	var replacementOnce sync.Once
	sessionDone := make(chan websocket.StatusCode, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/v1/console/ws" {
			t.Errorf("path = %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		if conn.Subprotocol() != "binary" {
			t.Errorf("subprotocol = %q", conn.Subprotocol())
			return
		}
		if connections.Add(1) > 1 {
			replacementOnce.Do(func() { close(replacement) })
			for {
				if _, _, err := conn.Read(context.Background()); err != nil {
					return
				}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, []byte(agentConsoleTestVMID)); err != nil {
			t.Errorf("assignment write: %v", err)
			return
		}
		typ, data, err := conn.Read(ctx)
		if err != nil || typ != websocket.MessageText || string(data) != "ready" {
			t.Errorf("ready: typ=%v data=%q err=%v", typ, data, err)
			return
		}
		typ, data, err = conn.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || string(data) != "RFB 003.008\n" {
			t.Errorf("banner: typ=%v data=%q err=%v", typ, data, err)
			return
		}
		if err := conn.Write(ctx, websocket.MessageBinary, []byte("ping")); err != nil {
			t.Errorf("browser input write: %v", err)
			return
		}
		typ, data, err = conn.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || string(data) != "echo:ping" {
			t.Errorf("guest echo: typ=%v data=%q err=%v", typ, data, err)
			return
		}
		if err := conn.Close(websocket.StatusNormalClosure, ""); err != nil {
			t.Errorf("session close: %v", err)
			return
		}
		sessionDone <- websocket.StatusNormalClosure
	}))
	defer server.Close()
	client := testConsoleHeartbeatClient(t, server)
	opener := newFakeConsoleOpener()
	defer opener.cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunConsoleLoop(ctx, client, opener, func(format string, args ...any) { t.Logf(format, args...) })
	}()

	select {
	case vmID := <-opener.opened:
		if vmID != agentConsoleTestVMID {
			t.Fatalf("opened VM = %q", vmID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not open the assigned display")
	}
	select {
	case <-replacement:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not open a replacement idle channel")
	}
	select {
	case code := <-sessionDone:
		if code != websocket.StatusNormalClosure {
			t.Fatalf("session close = %v", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("console session did not finish")
	}
	select {
	case <-opener.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not close the guest display connection")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("console loop did not stop")
	}
}

func TestRunConsoleLoopReportsDisplayFailure(t *testing.T) {
	var connections atomic.Int32
	reported := make(chan websocket.StatusCode, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		if connections.Add(1) > 1 {
			for {
				if _, _, err := conn.Read(context.Background()); err != nil {
					return
				}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, []byte(agentConsoleTestVMID)); err != nil {
			return
		}
		_, _, err = conn.Read(ctx)
		reported <- websocket.CloseStatus(err)
	}))
	defer server.Close()
	client := testConsoleHeartbeatClient(t, server)
	opener := newFakeConsoleOpener()
	opener.err = errors.New("VM has no VNC display")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunConsoleLoop(ctx, client, opener, nil)
	}()
	select {
	case code := <-reported:
		if code != websocket.StatusInternalError {
			t.Fatalf("close status = %v", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not report the display failure")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("console loop did not stop")
	}
}
