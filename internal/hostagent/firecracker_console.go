package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const serialConsoleScrollbackBytes = 64 * 1024

// SerialConsoleHub buffers the most recent 64 KiB of guest serial output and
// fans live output out to attached Unix socket clients without sending EOF to
// the guest stdin when clients disconnect.
type SerialConsoleHub struct {
	mu      sync.Mutex
	maxBuf  int
	buf     []byte
	clients map[net.Conn]struct{}
}

func NewSerialConsoleHub(maxBuf int) *SerialConsoleHub {
	if maxBuf <= 0 {
		maxBuf = serialConsoleScrollbackBytes
	}
	return &SerialConsoleHub{
		maxBuf:  maxBuf,
		clients: make(map[net.Conn]struct{}),
	}
}

func (h *SerialConsoleHub) WriteFromGuest(p []byte) {
	if len(p) == 0 {
		return
	}
	h.mu.Lock()
	if len(p) >= h.maxBuf {
		h.buf = append(h.buf[:0], p[len(p)-h.maxBuf:]...)
	} else {
		total := len(h.buf) + len(p)
		if total > h.maxBuf {
			drop := total - h.maxBuf
			copy(h.buf, h.buf[drop:])
			h.buf = h.buf[:len(h.buf)-drop]
		}
		h.buf = append(h.buf, p...)
	}
	clients := make([]net.Conn, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.Unlock()

	for _, c := range clients {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(p); err != nil {
			h.removeClient(c)
		}
	}
}

func (h *SerialConsoleHub) addClient(c net.Conn) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	snapshot := make([]byte, len(h.buf))
	copy(snapshot, h.buf)
	h.clients[c] = struct{}{}
	return snapshot
}

func (h *SerialConsoleHub) removeClient(c net.Conn) {
	h.mu.Lock()
	_, ok := h.clients[c]
	if ok {
		delete(h.clients, c)
	}
	h.mu.Unlock()
	if ok {
		_ = c.Close()
	}
}

func (h *SerialConsoleHub) closeAll() {
	h.mu.Lock()
	clients := make([]net.Conn, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
		delete(h.clients, c)
	}
	h.mu.Unlock()
	for _, c := range clients {
		_ = c.Close()
	}
}

func (h *SerialConsoleHub) ServeUnix(ctx context.Context, sockPath string, guestStdin io.Writer) error {
	if strings.TrimSpace(sockPath) == "" || !filepath.IsAbs(sockPath) {
		return errors.New("serial console socket path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen serial console socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("restrict serial console socket %s: %w", sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		h.closeAll()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go h.handleClient(conn, guestStdin)
	}
}

func (h *SerialConsoleHub) handleClient(conn net.Conn, guestStdin io.Writer) {
	defer h.removeClient(conn)
	snapshot := h.addClient(conn)
	if len(snapshot) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(snapshot); err != nil {
			return
		}
	}
	_ = conn.SetWriteDeadline(time.Time{})
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 && guestStdin != nil {
			if _, werr := guestStdin.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// RunFirecrackerConsoleWrapper runs a Firecracker (or jailer) command with its
// serial stdin/stdout/stderr bridged to a local Unix socket and 64 KiB scrollback.
func RunFirecrackerConsoleWrapper(ctx context.Context, sockPath string, command []string) error {
	return RunFirecrackerConsoleWrapperWithLock(ctx, sockPath, "", command)
}

// RunFirecrackerConsoleWrapperWithLock optionally holds an exclusive POSIX/NFSv4
// write lock on lockPath for the lifetime of the child Firecracker process.
func RunFirecrackerConsoleWrapperWithLock(ctx context.Context, sockPath, lockPath string, command []string) error {
	return RunFirecrackerConsoleWrapperWithLockReady(ctx, sockPath, lockPath, "", command)
}

// RunFirecrackerConsoleWrapperWithLockReady acquires lockPath for the lifetime
// of command and, if lockReadyPath is non-empty, writes its PID to lockReadyPath
// after acquiring the lock and before spawning command.
func RunFirecrackerConsoleWrapperWithLockReady(ctx context.Context, sockPath, lockPath, lockReadyPath string, command []string) error {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return errors.New("fc-console requires a command to execute")
	}
	if strings.TrimSpace(lockPath) != "" {
		var lockFile *os.File
		var err error
		deadline := time.Now().Add(3 * time.Second)
		for {
			lockFile, err = AcquireExclusiveVMLock(lockPath)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
		defer lockFile.Close()
		if readyPath := strings.TrimSpace(lockReadyPath); readyPath != "" {
			if err := os.MkdirAll(filepath.Dir(readyPath), 0o700); err != nil {
				return err
			}
			tmp := fmt.Sprintf("%s.%d.tmp", readyPath, os.Getpid())
			if err := os.WriteFile(tmp, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
				return err
			}
			if err := os.Rename(tmp, readyPath); err != nil {
				_ = os.Remove(tmp)
				return err
			}
			defer os.Remove(readyPath)
		}
	}
	cmd := exec.Command(command[0], command[1:]...)
	stdinW, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinW.Close()
		return err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinW.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdinW.Close()
		return err
	}

	hub := NewSerialConsoleHub(serialConsoleScrollbackBytes)
	serveCtx, stopServe := context.WithCancel(ctx)
	defer stopServe()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-serveCtx.Done():
				return
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- hub.ServeUnix(serveCtx, sockPath, stdinW)
	}()

	var copyWG sync.WaitGroup
	pump := func(r io.Reader) {
		defer copyWG.Done()
		buf := make([]byte, 16*1024)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				hub.WriteFromGuest(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}
	copyWG.Add(2)
	go pump(stdoutPipe)
	go pump(stderrPipe)

	copyWG.Wait()
	_ = stdinW.Close()
	waitErr := cmd.Wait()
	stopServe()
	serveErr := <-errCh
	if waitErr != nil {
		if serveErr != nil {
			return errors.Join(waitErr, serveErr)
		}
		return waitErr
	}
	return serveErr
}

func (m *FirecrackerManager) ConsoleSocketPath(vmID string) string {
	return filepath.Join(m.RunDir, strings.ToLower(vmID)+".console.sock")
}

func (m *FirecrackerManager) LockReadyPath(vmID string) string {
	return filepath.Join(m.RunDir, strings.ToLower(vmID)+".lock-ready")
}

func waitForLockReady(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for lock acknowledgment file %s", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

// OpenConsole connects to a running Firecracker microVM's serial console socket.
func (m *FirecrackerManager) OpenConsole(ctx context.Context, vmID string) (net.Conn, error) {
	if m == nil || !validUUID(vmID) {
		return nil, errors.New("invalid firecracker console request")
	}
	sockPath := m.ConsoleSocketPath(vmID)
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("connect to firecracker serial console: %w", err)
	}
	return conn, nil
}

// CompositeConsoleOpener routes Firecracker microVMs to their serial console
// socket when present, and falls back to libvirt VNC for KVM guests.
type CompositeConsoleOpener struct {
	Firecracker *FirecrackerManager
	Libvirt     *LibvirtManager
}

func (o *CompositeConsoleOpener) OpenConsole(ctx context.Context, vmID string) (net.Conn, error) {
	if o == nil {
		return nil, errors.New("console opener is not configured")
	}
	if o.Firecracker != nil && validUUID(vmID) {
		sockPath := o.Firecracker.ConsoleSocketPath(vmID)
		if _, err := os.Stat(sockPath); err == nil {
			return o.Firecracker.OpenConsole(ctx, vmID)
		}
		if o.Firecracker.HasRunningUnit(ctx, vmID) {
			return nil, fmt.Errorf("firecracker serial console unavailable for VM %s: stop and start the microVM to attach console", vmID)
		}
	}
	if o.Libvirt != nil {
		return o.Libvirt.OpenConsole(ctx, vmID)
	}
	return nil, errors.New("no console backend available for VM")
}
