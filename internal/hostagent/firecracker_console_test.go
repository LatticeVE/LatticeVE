package hostagent

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFirecrackerConsoleWrapperReportsSocketBindError(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	err := RunFirecrackerConsoleWrapper(context.Background(), filepath.Join(blocker, "console.sock"), []string{"/bin/sh", "-c", "exit 0"})
	if err == nil {
		t.Fatal("expected socket bind error from console wrapper")
	}
}

func TestSerialConsoleHubScrollbackAndReconnect(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fc-hub-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "vm.sock")
	hub := NewSerialConsoleHub(16)

	var stdinBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- hub.ServeUnix(ctx, sockPath, &stdinBuf)
	}()

	// Wait for socket to appear.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Write > 16 bytes so ring buffer keeps only the last 16 bytes.
	hub.WriteFromGuest([]byte("0123456789ABCDEFGHIJ"))

	c1, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	got := make([]byte, 16)
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("read replay: %v", err)
	}
	if string(got) != "456789ABCDEFGHIJ" {
		t.Fatalf("replay = %q, want %q", got, "456789ABCDEFGHIJ")
	}
	if _, err := c1.Write([]byte("ls\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = c1.Close()

	// Reconnect a second client after first disconnects and verify live fan-out.
	c2, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatalf("read replay c2: %v", err)
	}
	hub.WriteFromGuest([]byte("OK!"))
	live := make([]byte, 3)
	if _, err := io.ReadFull(c2, live); err != nil {
		t.Fatalf("read live c2: %v", err)
	}
	if string(live) != "OK!" {
		t.Fatalf("live = %q, want OK!", live)
	}
	if !strings.Contains(stdinBuf.String(), "ls\n") {
		t.Fatalf("stdin = %q, want ls\\n", stdinBuf.String())
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeUnix: %v", err)
	}
}

func TestRunFirecrackerConsoleWrapperEcho(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fc-wrap-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "echo.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- RunFirecrackerConsoleWrapper(ctx, sockPath, []string{"/bin/sh", "-c", "read line; echo \"got:$line\""})
	}()

	var conn net.Conn
	for i := 0; i < 50; i++ {
		conn, err = net.Dial("unix", sockPath)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial wrapper socket: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello\n")); err != nil {
		t.Fatalf("write to guest: %v", err)
	}
	out, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read from guest: %v", err)
	}
	if !strings.Contains(string(out), "got:hello") {
		t.Fatalf("output = %q, want got:hello", string(out))
	}
	if err := <-errCh; err != nil {
		t.Fatalf("wrapper exit: %v", err)
	}
}

type consoleTestRunner struct {
	calls [][]string
}

func (r *consoleTestRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return nil, os.ErrNotExist
	}
	return nil, nil
}

type okRoundTripper struct{}

func (okRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Status:     "204 No Content",
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
	}, nil
}

func TestStartMicroVMWrapsCommandWithConsoleWrapper(t *testing.T) {
	runner := &consoleTestRunner{}
	dir := t.TempDir()
	vmID := "11111111-1111-4111-8111-111111111111"
	mgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", dir)
	mgr.ConsoleWrapperPath = "/usr/local/bin/latticeve-agent"
	mgr.Runner = runner
	mgr.WaitForSocket = func(context.Context, string) error { return nil }
	mgr.HTTPClientFactory = func(string) *http.Client { return &http.Client{Transport: okRoundTripper{}} }

	if err := mgr.StartMicroVM(context.Background(), FirecrackerSpec{
		VMID: vmID, CPUs: 1, MemoryBytes: 256 << 20, RootfsPath: "/pool/rootfs.ext4",
	}); err != nil {
		t.Fatalf("StartMicroVM: %v", err)
	}

	var found string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "systemd-run" {
			found = strings.Join(call, " ")
		}
	}
	wantSubstr := "/usr/local/bin/latticeve-agent fc-console --socket " + mgr.ConsoleSocketPath(vmID) + " --lock " + mgr.VMLockPath("/pool/rootfs.ext4") + " -- /usr/bin/firecracker --api-sock"
	if !strings.Contains(found, wantSubstr) {
		t.Fatalf("systemd-run call = %q, want substring %q", found, wantSubstr)
	}
	if !strings.Contains(found, "--property=KillMode=control-group") {
		t.Fatalf("systemd-run call = %q, want --property=KillMode=control-group", found)
	}
}

type activeUnitRunner struct{}

func (activeUnitRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return nil, nil
	}
	return nil, os.ErrNotExist
}

func TestCompositeConsoleOpenerDoesNotFallBackToLibvirtForFirecrackerUnit(t *testing.T) {
	dir := t.TempDir()
	vmID := "22222222-2222-4222-8222-222222222222"
	mgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", dir)
	mgr.Runner = activeUnitRunner{}

	opener := &CompositeConsoleOpener{
		Firecracker: mgr,
		Libvirt:     NewLibvirtManager(nil),
	}
	_, err := opener.OpenConsole(context.Background(), vmID)
	if err == nil || !strings.Contains(err.Error(), "stop and start the microVM") {
		t.Fatalf("OpenConsole error = %v, want Firecracker restart-required error", err)
	}
}
