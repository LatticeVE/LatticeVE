package k3s

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"
)

func ValidK3sVersion(v string) bool {
	if len(v) < 8 || len(v) > 64 || v[0] != 'v' || !strings.Contains(v, "+k3s") {
		return false
	}
	for _, r := range v {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '+' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

type NodeBootstrapSpec struct {
	ClusterName       string
	NodeName          string
	Role              string
	K3sVersion        string
	ServerURL         string
	JoinToken         string
	NodeIP            string
	IsInitServer      bool
	SANs              []string
	SSHAuthorizedKeys []string
}

// RenderCloudInitUserData generates a cloud-config YAML payload that writes
// /etc/rancher/k3s/config.yaml with mode 0600 so secrets are never passed via
// process command-line arguments.
func RenderCloudInitUserData(spec NodeBootstrapSpec) ([]byte, error) {
	if !ValidK3sVersion(spec.K3sVersion) {
		return nil, errors.New("invalid k3s version")
	}
	if spec.Role != "server" && spec.Role != "agent" {
		return nil, errors.New("k3s node role must be server or agent")
	}
	if !safeYAMLAtom(spec.NodeName, 128) || !safeYAMLAtom(spec.JoinToken, 256) {
		return nil, errors.New("invalid node name or join token")
	}
	if spec.NodeIP != "" {
		addr, err := netip.ParseAddr(spec.NodeIP)
		if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, errors.New("invalid node IP")
		}
	}
	if !spec.IsInitServer {
		parsed, err := url.Parse(spec.ServerURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(spec.ServerURL, " \t\r\n\x00'\"") {
			return nil, errors.New("joining k3s nodes require a valid HTTPS server URL")
		}
	}
	for _, san := range spec.SANs {
		if !safeYAMLAtom(san, 253) {
			return nil, errors.New("invalid TLS SAN")
		}
	}
	for _, key := range spec.SSHAuthorizedKeys {
		if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
			return nil, errors.New("invalid SSH authorized key")
		}
	}

	var cfg bytes.Buffer
	fmt.Fprintf(&cfg, "token: %q\n", spec.JoinToken)
	fmt.Fprintf(&cfg, "node-name: %q\n", spec.NodeName)
	if spec.NodeIP != "" {
		fmt.Fprintf(&cfg, "node-ip: %q\n", spec.NodeIP)
	}
	if spec.Role == "server" {
		if spec.IsInitServer {
			cfg.WriteString("cluster-init: true\n")
		} else {
			fmt.Fprintf(&cfg, "server: %q\n", spec.ServerURL)
		}
		if len(spec.SANs) > 0 {
			cfg.WriteString("tls-san:\n")
			for _, san := range spec.SANs {
				fmt.Fprintf(&cfg, "  - %q\n", san)
			}
		}
	} else {
		fmt.Fprintf(&cfg, "server: %q\n", spec.ServerURL)
	}

	var out bytes.Buffer
	out.WriteString("#cloud-config\n")
	if len(spec.SSHAuthorizedKeys) > 0 {
		out.WriteString("ssh_authorized_keys:\n")
		for _, key := range spec.SSHAuthorizedKeys {
			fmt.Fprintf(&out, "  - %q\n", strings.TrimSpace(key))
		}
	}
	out.WriteString("write_files:\n")
	out.WriteString("  - path: /etc/rancher/k3s/config.yaml\n")
	out.WriteString("    permissions: '0600'\n")
	out.WriteString("    owner: root:root\n")
	out.WriteString("    content: |\n")
	for _, line := range strings.Split(strings.TrimSuffix(cfg.String(), "\n"), "\n") {
		out.WriteString("      " + line + "\n")
	}
	out.WriteString("runcmd:\n")
	if spec.Role == "server" {
		fmt.Fprintf(&out, "  - [sh, -c, \"curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=%s INSTALL_K3S_EXEC=server sh -\"]\n", spec.K3sVersion)
	} else {
		fmt.Fprintf(&out, "  - [sh, -c, \"curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=%s INSTALL_K3S_EXEC=agent sh -\"]\n", spec.K3sVersion)
	}
	return out.Bytes(), nil
}

func safeYAMLAtom(v string, maxLen int) bool {
	return v != "" && len(v) <= maxLen && !strings.ContainsAny(v, " \t\r\n\x00'\"`$;|&<>\\")
}
