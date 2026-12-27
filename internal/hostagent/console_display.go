package hostagent

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// OpenConsole dials the VNC display of a running libvirt domain. Only
// loopback TCP listeners and UNIX sockets are accepted; a display bound to any
// other address is rejected so the hypervisor console is never reachable off
// the host.
func (m *LibvirtManager) OpenConsole(ctx context.Context, vmID string) (net.Conn, error) {
	if m == nil || m.runner == nil || !validUUID(vmID) {
		return nil, errors.New("invalid VM console request")
	}
	id := strings.ToLower(vmID)
	out, err := m.runner.Run(ctx, "dumpxml", id)
	if err != nil {
		return nil, fmt.Errorf("virsh dumpxml: %w", err)
	}
	network, address, err := parseVNCDisplay(out, id)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("connect to VM display: %w", err)
	}
	return conn, nil
}

type domainDisplayXML struct {
	UUID    string `xml:"uuid"`
	Devices struct {
		Graphics []graphicsXML `xml:"graphics"`
	} `xml:"devices"`
}

type graphicsXML struct {
	Type      string      `xml:"type,attr"`
	Port      int         `xml:"port,attr"`
	Listen    string      `xml:"listen,attr"`
	Socket    string      `xml:"socket,attr"`
	Listeners []listenXML `xml:"listen"`
}

type listenXML struct {
	Type    string `xml:"type,attr"`
	Address string `xml:"address,attr"`
	Socket  string `xml:"socket,attr"`
}

func parseVNCDisplay(doc []byte, vmID string) (network, address string, err error) {
	var parsed domainDisplayXML
	if err := xml.Unmarshal(doc, &parsed); err != nil {
		return "", "", errors.New("VM domain XML is invalid")
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.UUID), vmID) {
		return "", "", errors.New("VM domain identity does not match the requested VM")
	}
	for _, g := range parsed.Devices.Graphics {
		if g.Type != "vnc" {
			continue
		}
		socketPath := strings.TrimSpace(g.Socket)
		listenAddr := strings.TrimSpace(g.Listen)
		for _, l := range g.Listeners {
			if strings.TrimSpace(l.Socket) != "" {
				socketPath = strings.TrimSpace(l.Socket)
			}
			if strings.TrimSpace(l.Address) != "" {
				listenAddr = strings.TrimSpace(l.Address)
			}
		}
		if socketPath != "" {
			if !filepath.IsAbs(socketPath) || strings.ContainsRune(socketPath, '\x00') || filepath.Clean(socketPath) != socketPath {
				return "", "", errors.New("VM VNC socket path is invalid")
			}
			return "unix", socketPath, nil
		}
		if g.Port < 1 || g.Port > 65535 {
			return "", "", errors.New("VM VNC display port is invalid")
		}
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}
		ip := net.ParseIP(listenAddr)
		if ip == nil || !ip.IsLoopback() {
			return "", "", errors.New("VM VNC display is not bound to loopback")
		}
		return "tcp", net.JoinHostPort(listenAddr, strconv.Itoa(g.Port)), nil
	}
	return "", "", errors.New("VM has no VNC display")
}
