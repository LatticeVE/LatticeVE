package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/latticeve/latticeve/internal/catalog"
)

func TestConsoleAgentHandshakeRespectsOverallDeadline(t *testing.T) {
	hub := NewConsoleHub()
	hub.agentWait = 150 * time.Millisecond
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

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	typ, data, err := agentConn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(data) != consoleTestVMID {
		t.Fatalf("agent assignment: typ=%v data=%q err=%v", typ, data, err)
	}
	// The agent never sends "ready"; the overall consoleAgentWait deadline must
	// bound the per-channel handshake rather than waiting consoleReadyTimeout.
	start := time.Now()
	_, _, err = browser.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusInternalError {
		t.Fatalf("browser close status = %v err=%v", websocket.CloseStatus(err), err)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("browser waited %v for handshake deadline", elapsed)
	}
}
