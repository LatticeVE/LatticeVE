package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type dumpxmlRunner struct {
	dumpxml string
	err     error
	args    []string
}

func (r *dumpxmlRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.args = append([]string(nil), args...)
	if r.err != nil {
		return nil, r.err
	}
	return []byte(r.dumpxml), nil
}

func TestOpenConsoleDialsLoopbackVNCDisplay(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	vmID := "00000000-0000-4000-8000-000000000011"
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	runner := &dumpxmlRunner{dumpxml: fmt.Sprintf(`<domain type='kvm'><uuid>%s</uuid><devices><graphics type='vnc' port='%d' autoport='yes' listen='127.0.0.1'><listen type='address' address='127.0.0.1'/></graphics></devices></domain>`, vmID, port)}
	mgr := NewLibvirtManager(runner)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := mgr.OpenConsole(ctx, strings.ToUpper(vmID))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if len(runner.args) != 2 || runner.args[0] != "dumpxml" || runner.args[1] != vmID {
		t.Fatalf("virsh args = %v", runner.args)
	}
	if _, err := conn.Write([]byte("RFB probe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("RFB probe"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "RFB probe" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestOpenConsoleDialsUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "vnc.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("RFB"))
	}()
	vmID := "00000000-0000-4000-8000-000000000012"
	runner := &dumpxmlRunner{dumpxml: fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' socket='%s'/></devices></domain>`, vmID, socketPath)}
	conn, err := NewLibvirtManager(runner).OpenConsole(context.Background(), vmID)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "RFB" {
		t.Fatalf("banner = %q err=%v", buf, err)
	}
}

func TestOpenConsoleRejectsUnsafeOrMissingDisplays(t *testing.T) {
	vmID := "00000000-0000-4000-8000-000000000013"
	for _, tc := range []struct {
		name    string
		dumpxml string
		runner  error
	}{
		{"virsh failure", "", errors.New("virsh failed")},
		{"invalid XML", "<domain", nil},
		{"identity mismatch", `<domain><uuid>00000000-0000-4000-8000-000000000099</uuid><devices><graphics type='vnc' port='5900' listen='127.0.0.1'/></devices></domain>`, nil},
		{"no graphics", fmt.Sprintf(`<domain><uuid>%s</uuid><devices/></domain>`, vmID), nil},
		{"spice only", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='spice' port='5900' listen='127.0.0.1'/></devices></domain>`, vmID), nil},
		{"wildcard listener", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' port='5900' listen='0.0.0.0'/></devices></domain>`, vmID), nil},
		{"network listener", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' port='5900' listen='127.0.0.1'><listen type='address' address='192.168.1.10'/></graphics></devices></domain>`, vmID), nil},
		{"missing port", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' port='-1' listen='127.0.0.1'/></devices></domain>`, vmID), nil},
		{"relative socket", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' socket='vnc.sock'/></devices></domain>`, vmID), nil},
		{"unclean socket", fmt.Sprintf(`<domain><uuid>%s</uuid><devices><graphics type='vnc' socket='/tmp/../vnc.sock'/></devices></domain>`, vmID), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewLibvirtManager(&dumpxmlRunner{dumpxml: tc.dumpxml, err: tc.runner})
			if conn, err := mgr.OpenConsole(context.Background(), vmID); err == nil {
				conn.Close()
				t.Fatal("unsafe or missing display was accepted")
			}
		})
	}
}
