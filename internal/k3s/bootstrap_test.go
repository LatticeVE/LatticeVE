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
	if strings.Contains(string(flannelRaw), "disable-kube-proxy") || strings.Contains(string(flannelRaw), "cilium") {
		t.Fatalf("did not expect cilium config for explicit flannel:\n%s", string(flannelRaw))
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
