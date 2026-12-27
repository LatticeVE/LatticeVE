package hostagent

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestVMLockHelper(t *testing.T) {
	lockPath := os.Getenv("LATTICEVE_TEST_VM_LOCK")
	if lockPath == "" {
		return
	}
	f, err := AcquireExclusiveVMLock(lockPath)
	if err != nil {
		os.Exit(2)
	}
	defer f.Close()
	if hold := os.Getenv("LATTICEVE_TEST_VM_LOCK_HOLD"); hold != "" {
		_, _ = os.Stdout.WriteString("locked\n")
		time.Sleep(1500 * time.Millisecond)
	}
}

func TestAcquireExclusiveVMLockBlocksSecondProcess(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "vm.lock")

	holder := exec.Command(os.Args[0], "-test.run=^TestVMLockHelper$")
	holder.Env = append(os.Environ(), "LATTICEVE_TEST_VM_LOCK="+lockPath, "LATTICEVE_TEST_VM_LOCK_HOLD=1")
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatalf("start holder: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := stdout.Read(buf); err != nil {
		_ = holder.Process.Kill()
		t.Fatalf("wait for holder lock: %v", err)
	}

	// Second independent process must fail with ErrVMLockHeld.
	contender := exec.Command(os.Args[0], "-test.run=^TestVMLockHelper$")
	contender.Env = append(os.Environ(), "LATTICEVE_TEST_VM_LOCK="+lockPath)
	if err := contender.Run(); err == nil {
		_ = holder.Process.Kill()
		t.Fatal("expected second process to fail acquiring held VM lock")
	}

	// Directly in this process (also distinct from holder) must fail with ErrVMLockHeld.
	if f, err := AcquireExclusiveVMLock(lockPath); !errors.Is(err, ErrVMLockHeld) {
		if f != nil {
			_ = f.Close()
		}
		_ = holder.Process.Kill()
		t.Fatalf("AcquireExclusiveVMLock while held = %v, want ErrVMLockHeld", err)
	}

	if err := holder.Wait(); err != nil {
		t.Fatalf("holder wait: %v", err)
	}

	// After holder exits, acquiring the lock succeeds.
	f, err := AcquireExclusiveVMLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireExclusiveVMLock after release: %v", err)
	}
	_ = f.Close()
}

func TestRunFirecrackerConsoleWrapperWithLock(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fc-lock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "console.sock")
	lockPath := filepath.Join(dir, "vm.lock")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- RunFirecrackerConsoleWrapperWithLock(ctx, sockPath, lockPath, []string{"/bin/sh", "-c", "sleep 0.6"})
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
		t.Fatalf("dial console socket: %v", err)
	}
	_ = conn.Close()

	contender := exec.Command(os.Args[0], "-test.run=^TestVMLockHelper$")
	contender.Env = append(os.Environ(), "LATTICEVE_TEST_VM_LOCK="+lockPath)
	if err := contender.Run(); err == nil {
		t.Fatalf("expected wrapper to hold %s against another process", lockPath)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("wrapper exit: %v", err)
	}

	f, err := AcquireExclusiveVMLock(lockPath)
	if err != nil {
		t.Fatalf("expected lock release after wrapper exit: %v", err)
	}
	_ = f.Close()
}
