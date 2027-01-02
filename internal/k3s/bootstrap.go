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
	_, err := parseK3sVersion(v)
	return err == nil
}

type NodeBootstrapSpec struct {
	ClusterName       string
	NodeName          string
	Role              string
	CNI               string
	K3sVersion        string
	ServerURL         string
	JoinToken         string
	NodeIP            string
	IsInitServer      bool
	SANs              []string
	SSHAuthorizedKeys []string
	NodeLabels        map[string]string
	NodeTaints        []string
	CallbackURL       string
	CallbackToken     string
	ControllerCAPEM   string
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
	cni := strings.TrimSpace(spec.CNI)
	if cni == "" {
		cni = "cilium"
	}
	if cni != "cilium" && cni != "flannel" {
		return nil, errors.New("k3s cni must be cilium or flannel")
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
	if err := ValidateNodeLabels(spec.NodeLabels); err != nil {
		return nil, err
	}
	for _, taint := range spec.NodeTaints {
		if strings.TrimSpace(taint) == "" || !utf8.ValidString(taint) || strings.ContainsAny(taint, " \t\r\n\x00'\"`$;|&<>\\") {
			return nil, fmt.Errorf("invalid node taint %q", taint)
		}
	}
	callbackURL := strings.TrimSpace(spec.CallbackURL)
	callbackToken := strings.TrimSpace(spec.CallbackToken)
	controllerCAPEM := strings.TrimSpace(spec.ControllerCAPEM)
	hasCallback := spec.Role == "server" && callbackURL != ""
	if hasCallback {
		parsed, err := url.Parse(callbackURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(callbackURL, " \t\r\n\x00'\"`$;|&<>\\") {
			return nil, errors.New("k3s callback URL must be a valid HTTPS URL")
		}
		if !safeYAMLAtom(callbackToken, 256) {
			return nil, errors.New("invalid k3s callback token")
		}
		if controllerCAPEM != "" && (!utf8.ValidString(controllerCAPEM) || strings.ContainsRune(controllerCAPEM, '\x00')) {
			return nil, errors.New("invalid controller CA PEM")
		}
	}

	var cfg bytes.Buffer
	fmt.Fprintf(&cfg, "token: %q\n", spec.JoinToken)
	fmt.Fprintf(&cfg, "node-name: %q\n", spec.NodeName)
	if spec.NodeIP != "" {
		fmt.Fprintf(&cfg, "node-ip: %q\n", spec.NodeIP)
	}
	if spec.Role == "server" {
		if cni == "cilium" {
			cfg.WriteString("flannel-backend: \"none\"\n")
			cfg.WriteString("disable-network-policy: true\n")
			cfg.WriteString("disable-kube-proxy: true\n")
		}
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
	if labelArgs := SortedLabelArgs(spec.NodeLabels); len(labelArgs) > 0 {
		cfg.WriteString("node-label:\n")
		for _, lbl := range labelArgs {
			fmt.Fprintf(&cfg, "  - %q\n", lbl)
		}
	}
	if len(spec.NodeTaints) > 0 {
		cfg.WriteString("node-taint:\n")
		for _, taint := range spec.NodeTaints {
			fmt.Fprintf(&cfg, "  - %q\n", taint)
		}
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
	if cni == "flannel" {
		script := renderNFTablesPrepScript(spec.Role)
		out.WriteString("  - path: /usr/local/libexec/latticeve/k3s-prepare-nftables.sh\n")
		out.WriteString("    permissions: '0755'\n")
		out.WriteString("    owner: root:root\n")
		out.WriteString("    content: |\n")
		for _, line := range strings.Split(strings.TrimSuffix(script, "\n"), "\n") {
			out.WriteString("      " + line + "\n")
		}
	}
	if hasCallback {
		out.WriteString("  - path: /etc/latticeve/k3s-callback-header\n")
		out.WriteString("    permissions: '0600'\n")
		out.WriteString("    owner: root:root\n")
		out.WriteString("    content: |\n")
		fmt.Fprintf(&out, "      X-Cluster-Token: %s\n", callbackToken)
		if controllerCAPEM != "" {
			out.WriteString("  - path: /etc/latticeve/controller-ca.crt\n")
			out.WriteString("    permissions: '0644'\n")
			out.WriteString("    owner: root:root\n")
			out.WriteString("    content: |\n")
			for _, line := range strings.Split(controllerCAPEM, "\n") {
				out.WriteString("      " + line + "\n")
			}
		}
	}
	out.WriteString("runcmd:\n")
	if cni == "flannel" {
		out.WriteString("  - [\"/usr/local/libexec/latticeve/k3s-prepare-nftables.sh\"]\n")
	}
	if spec.Role == "server" {
		fmt.Fprintf(&out, "  - [sh, -c, \"curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=%s INSTALL_K3S_EXEC=server sh -\"]\n", spec.K3sVersion)
		if cni == "cilium" && spec.IsInitServer {
			host := spec.NodeIP
			if host == "" {
				host = "127.0.0.1"
			}
			ciliumCmd := fmt.Sprintf("mkdir -p /sys/fs/bpf && (mountpoint -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf || true) && for i in $(seq 1 150); do /usr/local/bin/k3s kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml get --raw /readyz >/dev/null 2>&1 && break; sleep 2; done && HELM_ARCH=$(case \"$(uname -m)\" in aarch64|arm64) echo arm64 ;; *) echo amd64 ;; esac) && curl -fsSL \"https://get.helm.sh/helm-v3.22.2-linux-${HELM_ARCH}.tar.gz\" | tar -xz -C /usr/local/bin --strip-components=1 \"linux-${HELM_ARCH}/helm\" && KUBECONFIG=/etc/rancher/k3s/k3s.yaml /usr/local/bin/helm upgrade --install cilium https://helm.cilium.io/cilium-1.20.6.tgz --namespace kube-system --set kubeProxyReplacement=true --set k8sServiceHost=%s --set k8sServicePort=6443 --set operator.replicas=1 --set ipam.mode=cluster-pool --set ipam.operator.clusterPoolIPv4PodCIDRList='{10.42.0.0/16}' --set ipam.operator.clusterPoolIPv4MaskSize=24", host)
			fmt.Fprintf(&out, "  - [sh, -c, %q]\n", ciliumCmd)
		}
		if hasCallback {
			cacertArg := ""
			if controllerCAPEM != "" {
				cacertArg = "--cacert /etc/latticeve/controller-ca.crt "
			}
			callbackCmd := fmt.Sprintf("for i in $(seq 1 150); do [ -s /etc/rancher/k3s/k3s.yaml ] && break; sleep 2; done; for i in $(seq 1 30); do curl -fsS --max-time 15 -X POST -H @/etc/latticeve/k3s-callback-header --data-binary @/etc/rancher/k3s/k3s.yaml %s%s && rm -f /etc/latticeve/k3s-callback-header && break; sleep 5; done", cacertArg, callbackURL)
			fmt.Fprintf(&out, "  - [sh, -c, %q]\n", callbackCmd)
		}
	} else {
		fmt.Fprintf(&out, "  - [sh, -c, \"curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=%s INSTALL_K3S_EXEC=agent sh -\"]\n", spec.K3sVersion)
	}
	return out.Bytes(), nil
}

func renderNFTablesPrepScript(role string) string {
	var b bytes.Buffer
	b.WriteString(`#!/bin/sh
set -eu
if modprobe -n xt_comment >/dev/null 2>&1 || [ -d /sys/module/xt_comment ]; then
  exit 0
fi
if ! command -v nft >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then
    dnf -y install nftables
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y nftables
  fi
fi
mkdir -p /usr/local/libexec/latticeve /etc/sysctl.d /etc/rancher/k3s /etc/systemd/system
printf '%s\n' 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-latticeve-k3s.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
if ! grep -q 'proxy-mode=nftables' /etc/rancher/k3s/config.yaml 2>/dev/null; then
  printf '%s\n' 'kube-proxy-arg:' '  - "proxy-mode=nftables"' >> /etc/rancher/k3s/config.yaml
fi
`)
	if role == "server" {
		b.WriteString(`if ! grep -q '^disable-network-policy:' /etc/rancher/k3s/config.yaml 2>/dev/null; then
  printf '%s\n' 'disable-network-policy: true' >> /etc/rancher/k3s/config.yaml
fi
`)
	}
	b.WriteString(`cat > /usr/local/libexec/latticeve/k3s-nft-masq.sh <<'MASQ'
#!/bin/sh
set -eu
nft delete table ip latticeve_k3s_masq 2>/dev/null || true
nft add table ip latticeve_k3s_masq
nft add chain ip latticeve_k3s_masq postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip latticeve_k3s_masq postrouting ip saddr 10.42.0.0/16 ip daddr != 10.42.0.0/16 masquerade
MASQ
chmod 0755 /usr/local/libexec/latticeve/k3s-nft-masq.sh
cat > /etc/systemd/system/latticeve-k3s-nft-masq.service <<'UNIT'
[Unit]
Description=LatticeVE K3s nftables pod masquerade
After=network-online.target
Before=k3s.service k3s-agent.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/libexec/latticeve/k3s-nft-masq.sh

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now latticeve-k3s-nft-masq.service
`)
	return b.String()
}

func safeYAMLAtom(v string, maxLen int) bool {
	return v != "" && len(v) <= maxLen && !strings.ContainsAny(v, " \t\r\n\x00'\"`$;|&<>\\")
}
