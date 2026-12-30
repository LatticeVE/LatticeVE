package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
)

const (
	consoleTestProjectID = "11111111-1111-4111-8111-111111111111"
	consoleTestVMID      = "22222222-2222-4222-8222-222222222222"
	consoleTestHostID    = "33333333-3333-4333-8333-333333333333"
)

type vmStore struct {
	vms []catalog.VM
	err error
}

func (s *vmStore) ListForPrincipal(context.Context, string, string) ([]catalog.Project, error) {
	return nil, s.err
}
func (s *vmStore) CreateProject(context.Context, string, string, map[string]int64) (catalog.Project, error) {
	return catalog.Project{}, s.err
}
func (s *vmStore) UpdateProject(context.Context, string, string) (catalog.Project, error) {
	return catalog.Project{}, s.err
}
func (s *vmStore) DeleteProject(context.Context, string) error {
	return s.err
}
func (s *vmStore) CreateVM(context.Context, catalog.Principal, string, catalog.VMCreateSpec) (catalog.VM, string, error) {
	return catalog.VM{}, "", s.err
}
func (s *vmStore) QueueVMAction(context.Context, catalog.Principal, string, string, string, string) (catalog.VM, string, error) {
	return catalog.VM{}, "", s.err
}
func (s *vmStore) ListVMs(context.Context, string) ([]catalog.VM, error) {
	return s.vms, s.err
}
func (s *vmStore) ListJobs(context.Context, string) ([]catalog.Job, error) {
	return nil, s.err
}
func (s *vmStore) GetJob(context.Context, string, string) (catalog.Job, error) {
	return catalog.Job{}, s.err
}
func (s *vmStore) ListNetworks(context.Context, string) ([]catalog.Network, error) {
	return nil, s.err
}
func (s *vmStore) CreateNetwork(context.Context, catalog.NetworkSpec) (catalog.Network, error) {
	return catalog.Network{}, s.err
}
func (s *vmStore) DeleteNetwork(context.Context, string, string) (catalog.Network, error) {
	return catalog.Network{}, s.err
}

type consoleAuthorizer struct {
	allow bool
	err   error
}

func (a consoleAuthorizer) AccountAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return a.allow, a.err
}
func (a consoleAuthorizer) ProjectAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return a.allow, a.err
}

type recordingHostTasks struct {
	verifyErr    error
	verifiedHost string
}

func (f *recordingHostTasks) VerifyHostCertificate(_ context.Context, hostID string, fingerprint []byte) error {
	f.verifiedHost = hostID
	if len(fingerprint) != 32 {
		return errors.New("fingerprint must be a SHA-256 digest")
	}
	return f.verifyErr
}
func (f *recordingHostTasks) HostCanDownloadTemplate(_ context.Context, _ string, _ []byte, _ string) error {
	return f.verifyErr
}
func (f *recordingHostTasks) ClaimHostVMTask(context.Context, string, []byte, time.Duration) (catalog.HostVMTask, bool, error) {
	return catalog.HostVMTask{}, false, nil
}
func (f *recordingHostTasks) RenewHostVMTask(context.Context, string, []byte, string, int64, time.Duration) error {
	return nil
}
func (f *recordingHostTasks) CompleteHostVMTask(context.Context, string, []byte, string, int64) error {
	return nil
}
func (f *recordingHostTasks) FailHostVMTask(context.Context, string, []byte, string, int64, error, time.Duration) error {
	return nil
}

func runningConsoleVM() catalog.VM {
	return catalog.VM{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "libvirt", State: "running", HostID: consoleTestHostID}
}

func consolePrincipal() authn.Principal {
	return authn.Principal{Issuer: "https://idp.example", Subject: "operator", Type: "user"}
}

func TestConsoleTicketIssuance(t *testing.T) {
	auth := fakeTokenAuthenticator{principal: consolePrincipal()}
	path := "/api/v1/projects/" + consoleTestProjectID + "/vms/" + consoleTestVMID + "/console"
	for _, tc := range []struct {
		name       string
		store      *vmStore
		authorizer AccountAuthorizer
		path       string
		header     string
		want       int
	}{
		{"unauthenticated", &vmStore{vms: []catalog.VM{runningConsoleVM()}}, accountRoleAuthorizer{true}, path, "", http.StatusUnauthorized},
		{"forbidden", &vmStore{vms: []catalog.VM{runningConsoleVM()}}, accountRoleAuthorizer{false}, path, "Bearer good", http.StatusForbidden},
		{"invalid VM identity", &vmStore{vms: []catalog.VM{runningConsoleVM()}}, accountRoleAuthorizer{true}, "/api/v1/projects/" + consoleTestProjectID + "/vms/not-a-uuid/console", "Bearer good", http.StatusBadRequest},
		{"VM missing", &vmStore{}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusNotFound},
		{"unsupported runtime has no console", &vmStore{vms: []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "qemu-custom", State: "running", HostID: consoleTestHostID}}}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusUnprocessableEntity},
		{"firecracker serial ticket", &vmStore{vms: []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "firecracker", State: "running", HostID: consoleTestHostID}}}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusOK},
		{"VM stopped", &vmStore{vms: []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "libvirt", State: "stopped", HostID: consoleTestHostID}}}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusConflict},
		{"VM has no host", &vmStore{vms: []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "libvirt", State: "running"}}}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusConflict},
		{"issued", &vmStore{vms: []catalog.VM{runningConsoleVM()}}, accountRoleAuthorizer{true}, path, "Bearer good", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := NewConsoleHub()
			handler := HandlerWithOptions(HandlerOptions{Projects: tc.store, Authenticator: auth, AccountAuthorizer: tc.authorizer, Console: hub})
			request := httptest.NewRequest(http.MethodPost, tc.path, nil)
			if tc.header != "" {
				request.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if tc.want != http.StatusOK {
				return
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", w.Header().Get("Cache-Control"))
			}
			var ticket struct {
				WSURL     string `json:"wsUrl"`
				Token     string `json:"token"`
				ExpiresAt string `json:"expiresAt"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &ticket); err != nil {
				t.Fatal(err)
			}
			if ticket.WSURL != "/api/v1/projects/"+consoleTestProjectID+"/vms/"+consoleTestVMID+"/console/ws" {
				t.Fatalf("wsUrl = %q", ticket.WSURL)
			}
			if len(ticket.Token) != 43 {
				t.Fatalf("token length = %d", len(ticket.Token))
			}
			expiresAt, err := time.Parse(time.RFC3339, ticket.ExpiresAt)
			if err != nil {
				t.Fatalf("expiresAt = %q: %v", ticket.ExpiresAt, err)
			}
			if remaining := time.Until(expiresAt); remaining < 20*time.Second || remaining > 31*time.Second {
				t.Fatalf("expiresAt is %v away", remaining)
			}
		})
	}
}

func TestConsoleTicketRedemptionIsSingleUseBoundAndShortLived(t *testing.T) {
	hub := NewConsoleHub()
	now := time.Unix(1_700_000_000, 0)
	hub.now = func() time.Time { return now }
	principal := consolePrincipal()

	token, expiresAt, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, strings.ToUpper(consoleTestHostID))
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.Equal(now.Add(30 * time.Second)) {
		t.Fatalf("expiresAt = %v", expiresAt)
	}
	if _, ok := hub.RedeemTicket(token, consoleTestProjectID, "44444444-4444-4444-8444-444444444444"); ok {
		t.Fatal("ticket redeemed for a different VM")
	}
	if _, ok := hub.RedeemTicket(token, consoleTestProjectID, consoleTestVMID); ok {
		t.Fatal("ticket redeemed after a mismatched attempt")
	}

	token, _, err = hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
	if err != nil {
		t.Fatal(err)
	}
	redeemed, ok := hub.RedeemTicket(token, consoleTestProjectID, consoleTestVMID)
	if !ok || redeemed.hostID != consoleTestHostID || redeemed.subject != "operator" || redeemed.issuer != "https://idp.example" {
		t.Fatalf("redeemed = %+v ok=%v", redeemed, ok)
	}
	if _, ok := hub.RedeemTicket(token, consoleTestProjectID, consoleTestVMID); ok {
		t.Fatal("ticket redeemed twice")
	}

	expiring, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if _, ok := hub.RedeemTicket(expiring, consoleTestProjectID, consoleTestVMID); ok {
		t.Fatal("expired ticket redeemed")
	}

	hub.Close()
	if _, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID); !errors.Is(err, errConsoleHubClosed) {
		t.Fatalf("issued ticket after Close: %v", err)
	}
}

func TestConsoleTicketAndSessionCapacityIsolation(t *testing.T) {
	hub := NewConsoleHub()
	now := time.Unix(1_700_000_000, 0)
	hub.now = func() time.Time { return now }
	principal := consolePrincipal()
	for i := 0; i < consoleTicketPrincipalLimit; i++ {
		if _, _, err := hub.IssueTicket(principal, consoleTestProjectID, fmt.Sprintf("22222222-2222-4222-8222-%012d", i), consoleTestHostID); err != nil {
			t.Fatalf("ticket %d: %v", i, err)
		}
	}
	if _, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID); !errors.Is(err, errConsoleTicketLimit) {
		t.Fatalf("per-principal ticket limit error = %v", err)
	}
	otherPrincipal := authn.Principal{Issuer: principal.Issuer, Subject: "other-operator", Type: "user"}
	if _, _, err := hub.IssueTicket(otherPrincipal, consoleTestProjectID, consoleTestVMID, consoleTestHostID); err != nil {
		t.Fatalf("other principal ticket: %v", err)
	}
	now = now.Add(consoleTicketTTL + time.Second)
	if _, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID); err != nil {
		t.Fatalf("ticket after expiry: %v", err)
	}

	projectID := "11111111-1111-4111-8111-111111111111"
	hostID := "33333333-3333-4333-8333-333333333333"
	principalKey := consolePrincipalKey(principal.Issuer, principal.Subject)
	for i := 0; i < consoleSessionsPerPrincipal; i++ {
		if _, err := hub.reserveSession(projectID, principalKey, hostID); err != nil {
			t.Fatalf("reserve session %d: %v", i, err)
		}
	}
	if _, err := hub.reserveSession(projectID, principalKey, hostID); !errors.Is(err, errConsoleSessionLimit) {
		t.Fatalf("per-principal session limit error = %v", err)
	}
	for i := 0; i < consoleSessionsPerProject-consoleSessionsPerPrincipal; i++ {
		key := fmt.Sprintf("other-%d", i)
		host := fmt.Sprintf("44444444-4444-4444-8444-%012d", i)
		if _, err := hub.reserveSession(projectID, key, host); err != nil {
			t.Fatalf("reserve project session %d: %v", i, err)
		}
	}
	if _, err := hub.reserveSession(projectID, "another", "55555555-5555-4555-8555-555555555555"); !errors.Is(err, errConsoleSessionLimit) {
		t.Fatalf("per-project session limit error = %v", err)
	}
	hub.Close()
}

func TestConsoleWebSocketRejections(t *testing.T) {
	vm := runningConsoleVM()
	principal := consolePrincipal()
	for _, tc := range []struct {
		name   string
		mutate func(hub *ConsoleHub, store *vmStore) (token string)
		auth   AccountAuthorizer
		want   int
	}{
		{
			name:   "missing token",
			mutate: func(hub *ConsoleHub, store *vmStore) string { return "" },
			auth:   consoleAuthorizer{allow: true},
			want:   http.StatusUnauthorized,
		},
		{
			name:   "unknown token",
			mutate: func(hub *ConsoleHub, store *vmStore) string { return "not-a-ticket" },
			auth:   consoleAuthorizer{allow: true},
			want:   http.StatusUnauthorized,
		},
		{
			name: "expired ticket",
			mutate: func(hub *ConsoleHub, store *vmStore) string {
				now := time.Unix(1_700_000_000, 0)
				hub.now = func() time.Time { return now }
				token, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
				if err != nil {
					t.Fatal(err)
				}
				hub.now = func() time.Time { return now.Add(31 * time.Second) }
				return token
			},
			auth: consoleAuthorizer{allow: true},
			want: http.StatusUnauthorized,
		},
		{
			name: "VM stopped after ticket issuance",
			mutate: func(hub *ConsoleHub, store *vmStore) string {
				token, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
				if err != nil {
					t.Fatal(err)
				}
				store.vms = []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "libvirt", State: "stopped", HostID: consoleTestHostID}}
				return token
			},
			auth: consoleAuthorizer{allow: true},
			want: http.StatusConflict,
		},
		{
			name: "VM moved host after ticket issuance",
			mutate: func(hub *ConsoleHub, store *vmStore) string {
				token, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
				if err != nil {
					t.Fatal(err)
				}
				store.vms = []catalog.VM{{ID: consoleTestVMID, ProjectID: consoleTestProjectID, Runtime: "libvirt", State: "running", HostID: "55555555-5555-4555-8555-555555555555"}}
				return token
			},
			auth: consoleAuthorizer{allow: true},
			want: http.StatusConflict,
		},
		{
			name: "project access revoked before redemption",
			mutate: func(hub *ConsoleHub, store *vmStore) string {
				token, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
				if err != nil {
					t.Fatal(err)
				}
				return token
			},
			auth: consoleAuthorizer{allow: false},
			want: http.StatusForbidden,
		},
		{
			name: "VM removed before redemption",
			mutate: func(hub *ConsoleHub, store *vmStore) string {
				token, _, err := hub.IssueTicket(principal, consoleTestProjectID, consoleTestVMID, consoleTestHostID)
				if err != nil {
					t.Fatal(err)
				}
				store.vms = nil
				return token
			},
			auth: consoleAuthorizer{allow: true},
			want: http.StatusNotFound,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := NewConsoleHub()
			hub.agentWait = 50 * time.Millisecond
			store := &vmStore{vms: []catalog.VM{vm}}
			handler := HandlerWithOptions(HandlerOptions{Projects: store, AccountAuthorizer: tc.auth, Console: hub})
			token := tc.mutate(hub, store)
			path := "/api/v1/projects/" + consoleTestProjectID + "/vms/" + consoleTestVMID + "/console/ws"
			if token != "" {
				path += "?token=" + url.QueryEscape(token)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestConsoleRelayForwardsBinaryFramesAndCloseCodes(t *testing.T) {
	hub := NewConsoleHub()
	hub.agentWait = 100 * time.Millisecond
	store := &vmStore{vms: []catalog.VM{runningConsoleVM()}}
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          store,
		Authenticator:     fakeTokenAuthenticator{principal: consolePrincipal()},
		AccountAuthorizer: consoleAuthorizer{allow: true},
		Console:           hub,
	})
	api := httptest.NewServer(handler)
	defer api.Close()

	registered := make(chan struct{})
	agentServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			t.Errorf("agent accept: %v", err)
			return
		}
		hub.RegisterAgent(consoleTestHostID, conn)
		close(registered)
	}))
	defer agentServer.Close()
	agentConn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(agentServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.CloseNow()
	<-registered

	request, err := http.NewRequest(http.MethodPost, api.URL+"/api/v1/projects/"+consoleTestProjectID+"/vms/"+consoleTestVMID+"/console", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer good")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ticket status = %d", response.StatusCode)
	}
	var ticket struct {
		WSURL string `json:"wsUrl"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&ticket); err != nil {
		t.Fatal(err)
	}
	browser, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(api.URL, "http")+ticket.WSURL+"?token="+url.QueryEscape(ticket.Token), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	if browser.Subprotocol() != "binary" {
		t.Fatalf("browser subprotocol = %q", browser.Subprotocol())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := agentConn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(data) != consoleTestVMID {
		t.Fatalf("agent assignment: typ=%v data=%q err=%v", typ, data, err)
	}
	if err := agentConn.Write(ctx, websocket.MessageText, []byte("ready")); err != nil {
		t.Fatal(err)
	}
	if err := agentConn.Write(ctx, websocket.MessageBinary, []byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	agentClosed := make(chan websocket.StatusCode, 1)
	go func() {
		for {
			typ, data, err := agentConn.Read(context.Background())
			if err != nil {
				agentClosed <- websocket.CloseStatus(err)
				return
			}
			if typ == websocket.MessageBinary {
				_ = agentConn.Write(context.Background(), websocket.MessageBinary, append([]byte("echo:"), data...))
			}
		}
	}()
	typ, data, err = browser.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "RFB 003.008\n" {
		t.Fatalf("browser greeting: typ=%v data=%q err=%v", typ, data, err)
	}
	if err := browser.Write(ctx, websocket.MessageBinary, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	typ, data, err = browser.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "echo:ping" {
		t.Fatalf("browser echo: typ=%v data=%q err=%v", typ, data, err)
	}
	if err := browser.Close(websocket.StatusNormalClosure, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-agentClosed:
		if code != websocket.StatusNormalClosure {
			t.Fatalf("agent close code = %v", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent channel was not closed after the browser left")
	}
}

func TestConsoleWebSocketReportsMissingAgent(t *testing.T) {
	hub := NewConsoleHub()
	hub.agentWait = 50 * time.Millisecond
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          &vmStore{vms: []catalog.VM{runningConsoleVM()}},
		AccountAuthorizer: consoleAuthorizer{allow: true},
		Console:           hub,
	})
	api := httptest.NewServer(handler)
	defer api.Close()
	token, _, err := hub.IssueTicket(consolePrincipal(), consoleTestProjectID, consoleTestVMID, consoleTestHostID)
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(api.URL, "http")+"/api/v1/projects/"+consoleTestProjectID+"/vms/"+consoleTestVMID+"/console/ws?token="+url.QueryEscape(token), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := conn.Read(ctx); websocket.CloseStatus(err) != websocket.StatusInternalError {
		t.Fatalf("close status = %v err=%v", websocket.CloseStatus(err), err)
	}
}

func TestConsoleHubCloseReleasesIdleAgentChannel(t *testing.T) {
	hub := NewConsoleHub()
	agentServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		hub.RegisterAgent(consoleTestHostID, conn)
	}))
	defer agentServer.Close()
	agentConn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(agentServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.CloseNow()
	waitForConsoleHub(t, hub, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		return len(hub.idle[consoleTestHostID]) == 1
	}, "idle agent channel was not registered")
	hub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := agentConn.Read(ctx); websocket.CloseStatus(err) != websocket.StatusGoingAway {
		t.Fatalf("idle agent close status = %v err=%v", websocket.CloseStatus(err), err)
	}
}

func TestConsoleHubCloseReleasesPendingBrowserSession(t *testing.T) {
	hub := NewConsoleHub()
	hub.agentWait = 5 * time.Second
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          &vmStore{vms: []catalog.VM{runningConsoleVM()}},
		AccountAuthorizer: consoleAuthorizer{allow: true},
		Console:           hub,
	})
	api := httptest.NewServer(handler)
	defer api.Close()
	agentServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		hub.RegisterAgent(consoleTestHostID, conn)
	}))
	defer agentServer.Close()
	agentConn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(agentServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.CloseNow()
	waitForConsoleHub(t, hub, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		return len(hub.idle[consoleTestHostID]) == 1
	}, "idle agent channel was not registered")

	token, _, err := hub.IssueTicket(consolePrincipal(), consoleTestProjectID, consoleTestVMID, consoleTestHostID)
	if err != nil {
		t.Fatal(err)
	}
	browser, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(api.URL, "http")+"/api/v1/projects/"+consoleTestProjectID+"/vms/"+consoleTestVMID+"/console/ws?token="+url.QueryEscape(token), &websocket.DialOptions{Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatal(err)
	}
	defer browser.CloseNow()
	waitForConsoleHub(t, hub, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		return len(hub.sessions) == 1
	}, "console session was not registered")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := agentConn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(data) != consoleTestVMID {
		t.Fatalf("pending agent assignment: typ=%v data=%q err=%v", typ, data, err)
	}
	hub.Close()
	if _, _, err := browser.Read(ctx); websocket.CloseStatus(err) != websocket.StatusGoingAway {
		t.Fatalf("browser close status = %v err=%v", websocket.CloseStatus(err), err)
	}
	if _, _, err := agentConn.Read(ctx); err == nil {
		t.Fatal("pending agent channel stayed open after hub shutdown")
	}
}

func waitForConsoleHub(t *testing.T, hub *ConsoleHub, ready func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal(message)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConsoleAgentChannelRequiresVerifiedHostCertificate(t *testing.T) {
	hub := NewConsoleHub()
	handler := HandlerWithOptions(HandlerOptions{Console: hub})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/agent/v1/console/ws", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured relay status = %d", w.Code)
	}

	tasks := &recordingHostTasks{}
	handler = HandlerWithOptions(HandlerOptions{Console: hub, HostTasks: tasks})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/agent/v1/console/ws", nil))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "Mutual") {
		t.Fatalf("missing certificate: status=%d header=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	tasks.verifyErr = catalog.ErrForbidden
	tlsServer, client := newConsoleMTLSServer(t, tasks, hub, consoleTestHostID)
	defer tlsServer.Close()
	agentURL := "wss" + strings.TrimPrefix(tlsServer.URL, "https") + "/api/agent/v1/console/ws"
	if _, _, err := websocket.Dial(context.Background(), agentURL, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{"binary"}}); err == nil {
		t.Fatal("rejected host certificate opened a console channel")
	}

	tasks.verifyErr = nil
	conn, _, err := websocket.Dial(context.Background(), agentURL, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{"binary"}})
	if err != nil {
		t.Fatalf("verified host certificate was rejected: %v", err)
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != "binary" {
		t.Fatalf("agent subprotocol = %q", conn.Subprotocol())
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		hub.mu.Lock()
		idle := len(hub.idle[consoleTestHostID])
		hub.mu.Unlock()
		if idle == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("verified agent channel was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tasks.verifiedHost != consoleTestHostID {
		t.Fatalf("verified host = %q", tasks.verifiedHost)
	}
}

func newConsoleMTLSServer(t *testing.T, tasks catalog.HostTasks, hub *ConsoleHub, hostID string) (*httptest.Server, *http.Client) {
	t.Helper()
	certPEM, keyPEM, err := hostagent.GenerateCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	ca, err := hostagent.LoadCertificateAuthority(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostURI, err := url.Parse("spiffe://latticeve/host/" + hostID)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}, URIs: []*url.URL{hostURI}}, hostKey)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(hostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	hostKeyDER, err := x509.MarshalECPrivateKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(issued.PEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: hostKeyDER}))
	if err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, serverTemplate, &serverKey.PublicKey, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverLeaf, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	serverPool := x509.NewCertPool()
	serverPool.AddCert(serverLeaf)

	srv := httptest.NewUnstartedServer(HandlerWithOptions(HandlerOptions{Console: hub, HostTasks: tasks}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.CertPool(),
	}
	srv.StartTLS()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverPool, Certificates: []tls.Certificate{clientCert}}}}
	return srv, client
}
