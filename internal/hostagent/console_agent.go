package hostagent

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	consoleStreamsPerHost   = 8
	consoleIdlePingInterval = 20 * time.Second
	consoleMaxMessageBytes  = 1 << 20
)

var errConsoleProtocol = errors.New("console protocol violation")

// ConsoleOpener opens the local display transport for a VM.
type ConsoleOpener interface {
	OpenConsole(ctx context.Context, vmID string) (net.Conn, error)
}

// RunConsoleLoop keeps outbound mTLS console channels available for the
// controller. The controller assigns one VM UUID per channel with a text
// frame; the agent replies with a text frame "ready" after opening the local
// display, then relays binary RFB frames until either side closes.
func RunConsoleLoop(ctx context.Context, client *HeartbeatClient, opener ConsoleOpener, logf func(string, ...any)) {
	if client == nil || opener == nil {
		return
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	var active atomic.Int32
	released := make(chan struct{}, 1)
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if active.Load() >= consoleStreamsPerHost {
			select {
			case <-ctx.Done():
				return
			case <-released:
			case <-time.After(time.Second):
			}
			continue
		}
		conn, err := dialConsoleChannel(ctx, client)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logf("console channel connect failed: %v", err)
			if !waitContext(ctx, backoff) {
				return
			}
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
			continue
		}
		backoff = time.Second
		vmID, err := awaitConsoleAssignment(ctx, conn)
		if err != nil {
			_ = conn.CloseNow()
			if ctx.Err() != nil {
				return
			}
			if !waitContext(ctx, backoff) {
				return
			}
			continue
		}
		active.Add(1)
		go func() {
			defer func() {
				active.Add(-1)
				select {
				case released <- struct{}{}:
				default:
				}
			}()
			serveConsoleSession(ctx, conn, vmID, opener, logf)
		}()
	}
}

func dialConsoleChannel(ctx context.Context, client *HeartbeatClient) (*websocket.Conn, error) {
	httpClient := client.httpClient()
	if httpClient == nil {
		return nil, errors.New("console transport is not configured")
	}
	streamClient := *httpClient
	streamClient.Timeout = 0
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, client.baseURL()+"/api/agent/v1/console/ws", &websocket.DialOptions{
		HTTPClient:      &streamClient,
		Subprotocols:    []string{"binary"},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	if conn.Subprotocol() != "binary" {
		_ = conn.Close(websocket.StatusPolicyViolation, "binary subprotocol required")
		return nil, errors.New("console channel did not negotiate the binary subprotocol")
	}
	conn.SetReadLimit(consoleMaxMessageBytes)
	return conn, nil
}

func awaitConsoleAssignment(ctx context.Context, conn *websocket.Conn) (string, error) {
	pingCtx, stopPing := context.WithCancel(ctx)
	defer stopPing()
	go func() {
		ticker := time.NewTicker(consoleIdlePingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-ticker.C:
				pctx, cancel := context.WithTimeout(pingCtx, 10*time.Second)
				err := conn.Ping(pctx)
				cancel()
				if err != nil {
					_ = conn.CloseNow()
					return
				}
			}
		}
	}()
	typ, data, err := conn.Read(ctx)
	stopPing()
	if err != nil {
		return "", err
	}
	if typ != websocket.MessageText {
		_ = conn.Close(websocket.StatusPolicyViolation, "assignment must be text")
		return "", errors.New("unexpected console assignment message type")
	}
	vmID := strings.ToLower(string(data))
	if len(data) != 36 || !validUUID(vmID) {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid VM identity")
		return "", errors.New("invalid console assignment")
	}
	return vmID, nil
}

func serveConsoleSession(ctx context.Context, conn *websocket.Conn, vmID string, opener ConsoleOpener, logf func(string, ...any)) {
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	guest, err := opener.OpenConsole(openCtx, vmID)
	cancel()
	if err != nil {
		logf("console display unavailable for VM %s: %v", vmID, err)
		_ = conn.Close(websocket.StatusInternalError, "display unavailable")
		return
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte("ready")); err != nil {
		_ = guest.Close()
		_ = conn.CloseNow()
		return
	}
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	type pumpResult struct {
		fromWebsocket bool
		err           error
	}
	results := make(chan pumpResult, 2)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, rerr := guest.Read(buf)
			if n > 0 {
				if werr := conn.Write(sctx, websocket.MessageBinary, buf[:n]); werr != nil {
					results <- pumpResult{false, werr}
					return
				}
			}
			if rerr != nil {
				results <- pumpResult{false, rerr}
				return
			}
		}
	}()
	go func() {
		for {
			typ, data, rerr := conn.Read(sctx)
			if rerr != nil {
				results <- pumpResult{true, rerr}
				return
			}
			if typ != websocket.MessageBinary {
				results <- pumpResult{true, errConsoleProtocol}
				return
			}
			if _, werr := guest.Write(data); werr != nil {
				results <- pumpResult{true, werr}
				return
			}
		}
	}()
	first := <-results
	if first.fromWebsocket {
		_ = guest.Close()
		if errors.Is(first.err, errConsoleProtocol) {
			_ = conn.Close(websocket.StatusPolicyViolation, "binary frames required")
		} else {
			_ = conn.CloseNow()
		}
	} else if errors.Is(first.err, io.EOF) {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	} else {
		_ = conn.Close(websocket.StatusInternalError, "")
	}
	stop()
	_ = guest.Close()
	select {
	case <-results:
	case <-time.After(2 * time.Second):
	}
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
