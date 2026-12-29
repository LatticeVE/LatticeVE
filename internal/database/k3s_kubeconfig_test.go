package database

import (
	"strings"
	"testing"
)

func TestRewriteKubeconfigServerHandlesQuotedAndCommentVariants(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "plain",
			raw:  "clusters:\n- cluster:\n    server: https://127.0.0.1:6443\n  name: default\n",
			want: "server: https://10.20.0.5:6443",
		},
		{
			name: "single-quoted-with-comment",
			raw:  "clusters:\n- cluster:\n    server: 'https://127.0.0.1:6443' # local\n  name: default\n",
			want: "server: https://10.20.0.5:6443",
		},
		{
			name: "double-quoted-ipv6-loopback",
			raw:  "clusters:\n- cluster:\n    server: \"https://[::1]:6443\"\n  name: default\n",
			want: "server: https://10.20.0.5:6443",
		},
		{
			name: "attacker-controlled-external-server",
			raw:  "clusters:\n- cluster:\n    server: https://169.254.169.254:6443\n  name: default\n",
			want: "server: https://10.20.0.5:6443",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := rewriteKubeconfigServer(tc.raw, "https://10.20.0.5:6443")
			if !strings.Contains(out, tc.want) {
				t.Fatalf("rewritten kubeconfig missing %q:\n%s", tc.want, out)
			}
			if strings.Contains(out, "127.0.0.1") || strings.Contains(out, "169.254.169.254") || strings.Contains(out, "[::1]") {
				t.Fatalf("rewritten kubeconfig retained original server:\n%s", out)
			}
		})
	}
	if out := rewriteKubeconfigServer("clusters: []\n", "https://10.20.0.5:6443"); strings.Contains(out, "10.20.0.5") {
		t.Fatalf("unexpected rewrite when kubeconfig has no server field: %s", out)
	}
}
