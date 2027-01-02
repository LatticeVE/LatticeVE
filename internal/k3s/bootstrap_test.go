package k3s

import (
	"strings"
	"testing"
)

func TestRenderCloudInitUserDataWithSSHKeys(t *testing.T) {
	raw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:       "lab",
		NodeName:          "k3s-lab-server-0",
		Role:              "server",
		K3sVersion:        "v1.31.4+k3s1",
		JoinToken:         "super-secret-token",
		NodeIP:            "192.168.1.201",
		IsInitServer:      true,
		SANs:              []string{"192.168.1.201"},
		SSHAuthorizedKeys: []string{"ssh-ed25519 AAAA... user@host"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "ssh_authorized_keys:\n  - \"ssh-ed25519 AAAA... user@host\"\n") {
		t.Fatalf("missing ssh_authorized_keys in cloud-config:\n%s", s)
	}
	if !strings.Contains(s, "flannel-backend: \"none\"") || !strings.Contains(s, "disable-kube-proxy: true") || !strings.Contains(s, "cilium-1.20.6.tgz") {
		t.Fatalf("expected default cilium configuration in cloud-config:\n%s", s)
	}
	if !strings.Contains(s, "/usr/local/bin/k3s kubectl") || !strings.Contains(s, "mount -t bpf bpffs /sys/fs/bpf") || !strings.Contains(s, "HELM_ARCH=") {
		t.Fatalf("expected hardened cilium init bootstrap in cloud-config:\n%s", s)
	}

	flannelRaw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:  "lab",
		NodeName:     "k3s-lab-server-0",
		Role:         "server",
		CNI:          "flannel",
		K3sVersion:   "v1.31.4+k3s1",
		JoinToken:    "super-secret-token",
		NodeIP:       "192.168.1.201",
		IsInitServer: true,
		SANs:         []string{"192.168.1.201"},
	})
	if err != nil {
		t.Fatal(err)
	}
	flannel := string(flannelRaw)
	if strings.Contains(flannel, "disable-kube-proxy") || strings.Contains(flannel, "cilium") {
		t.Fatalf("did not expect cilium config for explicit flannel:\n%s", flannel)
	}
	if !strings.Contains(flannel, "path: /usr/local/libexec/latticeve/k3s-prepare-nftables.sh") ||
		!strings.Contains(flannel, "proxy-mode=nftables") ||
		!strings.Contains(flannel, "latticeve-k3s-nft-masq.service") ||
		!strings.Contains(flannel, "disable-network-policy: true") {
		t.Fatalf("expected EL10 nftables prep script on flannel server:\n%s", flannel)
	}
	prepIdx := strings.Index(flannel, `["/usr/local/libexec/latticeve/k3s-prepare-nftables.sh"]`)
	installIdx := strings.Index(flannel, "get.k3s.io")
	if prepIdx < 0 || installIdx < 0 || prepIdx > installIdx {
		t.Fatalf("expected nftables prep script to run before get.k3s.io:\n%s", flannel)
	}

	flannelAgentRaw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName: "lab",
		NodeName:    "k3s-lab-agent-0",
		Role:        "agent",
		CNI:         "flannel",
		K3sVersion:  "v1.31.4+k3s1",
		ServerURL:   "https://192.168.1.201:6443",
		JoinToken:   "super-secret-token",
		NodeIP:      "192.168.1.202",
	})
	if err != nil {
		t.Fatal(err)
	}
	flannelAgent := string(flannelAgentRaw)
	if !strings.Contains(flannelAgent, "k3s-prepare-nftables.sh") || !strings.Contains(flannelAgent, "proxy-mode=nftables") {
		t.Fatalf("expected EL10 nftables prep script on flannel agent:\n%s", flannelAgent)
	}
	if strings.Contains(flannelAgent, "disable-network-policy: true") {
		t.Fatalf("flannel agent should not set server-only disable-network-policy:\n%s", flannelAgent)
	}

	_, err = RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:       "lab",
		NodeName:          "k3s-lab-server-0",
		Role:              "server",
		K3sVersion:        "v1.31.4+k3s1",
		JoinToken:         "super-secret-token",
		IsInitServer:      true,
		SSHAuthorizedKeys: []string{"ssh-ed25519 AAAA\nbad"},
	})
	if err == nil {
		t.Fatal("expected newline in SSH key to be rejected")
	}
}

func TestRenderCloudInitUserDataKubeconfigCallback(t *testing.T) {
	const (
		callbackURL   = "https://controller.example.test:8443/api/internal/k3s/1234/kubeconfig"
		callbackToken = "cb-secret-token-value"
		caPEM         = "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----"
	)

	raw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:     "lab",
		NodeName:        "k3s-lab-server-0",
		Role:            "server",
		CNI:             "flannel",
		K3sVersion:      "v1.31.4+k3s1",
		JoinToken:       "super-secret-token",
		NodeIP:          "192.168.1.201",
		IsInitServer:    true,
		CallbackURL:     callbackURL,
		CallbackToken:   callbackToken,
		ControllerCAPEM: caPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "path: /etc/latticeve/k3s-callback-header\n    permissions: '0600'") {
		t.Fatalf("missing callback header file:\n%s", s)
	}
	if !strings.Contains(s, "X-Cluster-Token: "+callbackToken) {
		t.Fatalf("missing callback token header content:\n%s", s)
	}
	if !strings.Contains(s, "path: /etc/latticeve/controller-ca.crt\n    permissions: '0644'") || !strings.Contains(s, "      MIIBTEST\n") {
		t.Fatalf("missing controller CA file:\n%s", s)
	}
	if !strings.Contains(s, "-H @/etc/latticeve/k3s-callback-header --data-binary @/etc/rancher/k3s/k3s.yaml --cacert /etc/latticeve/controller-ca.crt "+callbackURL) {
		t.Fatalf("missing curl callback command:\n%s", s)
	}
	runcmdPart := strings.SplitN(s, "runcmd:", 2)[1]
	if strings.Contains(runcmdPart, callbackToken) {
		t.Fatalf("callback token leaked into runcmd:\n%s", runcmdPart)
	}

	// Agent ignores callback fields.
	agentRaw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:     "lab",
		NodeName:        "k3s-lab-agent-0",
		Role:            "agent",
		CNI:             "flannel",
		K3sVersion:      "v1.31.4+k3s1",
		ServerURL:       "https://192.168.1.201:6443",
		JoinToken:       "super-secret-token",
		CallbackURL:     callbackURL,
		CallbackToken:   callbackToken,
		ControllerCAPEM: caPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(agentRaw), "k3s-callback-header") || strings.Contains(string(agentRaw), "controller-ca.crt") {
		t.Fatalf("agent should not render kubeconfig callback:\n%s", string(agentRaw))
	}

	// Validation rejects non-HTTPS, shell metacharacters, and missing/bad tokens.
	badCases := []struct {
		name  string
		url   string
		token string
	}{
		{"http", "http://controller.example.test:8443/cb", callbackToken},
		{"metachar", "https://controller.example.test:8443/cb;id", callbackToken},
		{"missing_token", callbackURL, ""},
		{"bad_token", callbackURL, "bad token"},
	}
	for _, tc := range badCases {
		_, err := RenderCloudInitUserData(NodeBootstrapSpec{
			ClusterName:   "lab",
			NodeName:      "k3s-lab-server-0",
			Role:          "server",
			CNI:           "flannel",
			K3sVersion:    "v1.31.4+k3s1",
			JoinToken:     "super-secret-token",
			IsInitServer:  true,
			CallbackURL:   tc.url,
			CallbackToken: tc.token,
		})
		if err == nil {
			t.Fatalf("case %s: expected error", tc.name)
		}
	}
}
