package lvecli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/coder/websocket"
	"github.com/latticeve/latticeve/internal/catalog"
	"golang.org/x/term"
)

// ConsoleOptions controls `lve vm console`.
type ConsoleOptions struct {
	URLOnly   bool
	LocalPort int
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	IsTTY     func() bool
}

func buildWebSocketURL(endpoint string, ticket ConsoleTicket) (string, error) {
	u, err := url.Parse(endpoint + ticket.WSURL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	q := u.Query()
	q.Set("token", ticket.Token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *Client) dialConsoleWS(ctx context.Context, ticket ConsoleTicket) (*websocket.Conn, error) {
	wsURL, err := buildWebSocketURL(c.Endpoint, ticket)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = c.TLSConfig
	httpClient := &http.Client{Transport: tr}
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:      httpClient,
		Subprotocols:    []string{"binary"},
		CompressionMode: websocket.CompressionDisabled,
	})
	return conn, err
}

// RunConsole opens a Firecracker serial console over WebSocket or starts a
// local TCP VNC proxy for KVM instances.
func RunConsole(ctx context.Context, client *Client, projectID string, vm catalog.VM, opts ConsoleOptions) error {
	ticket, err := client.IssueConsoleTicket(ctx, projectID, vm.ID)
	if err != nil {
		return err
	}
	if ticket.Protocol == "serial" {
		return runSerialConsole(ctx, client, ticket, opts)
	}
	webURL := fmt.Sprintf("%s/#/vms/%s/console", client.Endpoint, vm.ID)
	fmt.Fprintf(opts.Stdout, "Web console URL: %s\n", webURL)
	if opts.URLOnly {
		return nil
	}
	return runVNCProxy(ctx, client, ticket, opts)
}

func runSerialConsole(ctx context.Context, client *Client, ticket ConsoleTicket, opts ConsoleOptions) error {
	conn, err := client.dialConsoleWS(ctx, ticket)
	if err != nil {
		return fmt.Errorf("connect serial console: %w", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "client detached")

	conn.SetReadLimit(1 << 20)
	if opts.IsTTY != nil && opts.IsTTY() {
		if f, ok := opts.Stdin.(*os.File); ok {
			fd := int(f.Fd())
			if oldState, err := term.MakeRaw(fd); err == nil {
				defer term.Restore(fd, oldState)
			}
		}
	}
	fmt.Fprintf(opts.Stderr, "Connected to serial console (press Ctrl-] to detach).\r\n")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	// WS -> stdout
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				errCh <- err
				return
			}
			if _, wErr := opts.Stdout.Write(data); wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()
	// stdin -> WS (detach on Ctrl-] / 0x1d)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := opts.Stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				for i, b := range chunk {
					if b == 0x1d {
						if i > 0 {
							_ = conn.Write(ctx, websocket.MessageBinary, chunk[:i])
						}
						cancel()
						errCh <- nil
						return
					}
				}
				if wErr := conn.Write(ctx, websocket.MessageBinary, chunk); wErr != nil {
					errCh <- wErr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					cancel()
					errCh <- nil
					return
				}
				errCh <- err
				return
			}
		}
	}()

	err = <-errCh
	cancel()
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) ||
		websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway {
		return nil
	}
	return err
}

func runVNCProxy(ctx context.Context, client *Client, ticket ConsoleTicket, opts ConsoleOptions) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", opts.LocalPort))
	if err != nil {
		return fmt.Errorf("listen local VNC proxy: %w", err)
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	fmt.Fprintf(opts.Stdout, "VNC proxy listening on %s — connect with your VNC viewer (Ctrl-C to close).\n", ln.Addr().String())
	tcpConn, err := ln.Accept()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer tcpConn.Close()

	wsConn, err := client.dialConsoleWS(ctx, ticket)
	if err != nil {
		return fmt.Errorf("connect VNC WebSocket: %w", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "client closed")
	wsConn.SetReadLimit(4 << 20)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	go func() {
		for {
			_, data, err := wsConn.Read(ctx)
			if err != nil {
				errCh <- err
				return
			}
			if _, wErr := tcpConn.Write(data); wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := tcpConn.Read(buf)
			if n > 0 {
				if wErr := wsConn.Write(ctx, websocket.MessageBinary, buf[:n]); wErr != nil {
					errCh <- wErr
					return
				}
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()

	err = <-errCh
	cancel()
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) ||
		websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway {
		return nil
	}
	return err
}

// SelectSSHAddress picks a floating IP first, then IPv4, then IPv6.
func SelectSSHAddress(nics []catalog.Port) (string, error) {
	var firstV4, firstV6 string
	for _, nic := range nics {
		if strings.TrimSpace(nic.FloatingIP) != "" {
			return strings.TrimSpace(nic.FloatingIP), nil
		}
		for _, ip := range nic.IPAddresses {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if strings.Contains(ip, ":") {
				if firstV6 == "" {
					firstV6 = ip
				}
			} else if firstV4 == "" {
				firstV4 = ip
			}
		}
	}
	if firstV4 != "" {
		return firstV4, nil
	}
	if firstV6 != "" {
		return firstV6, nil
	}
	return "", errors.New("VM has no floating or private IP address assigned")
}

// BuildSSHArgs builds arguments for the system ssh binary.
func BuildSSHArgs(addr, user, identity string, port int, extra []string) []string {
	var args []string
	if port > 0 && port != 22 {
		args = append(args, "-p", strconv.Itoa(port))
	}
	if strings.TrimSpace(identity) != "" {
		args = append(args, "-i", strings.TrimSpace(identity))
	}
	target := addr
	if strings.TrimSpace(user) != "" {
		target = strings.TrimSpace(user) + "@" + addr
	}
	args = append(args, target)
	args = append(args, extra...)
	return args
}
