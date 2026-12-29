package authn

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestValidateHTTPSURLRejectsInternalTargets(t *testing.T) {
	for _, raw := range []string{
		"https://identity.example.test",
		"https://identity.example.test/realms/main",
		"https://93.184.216.34/jwks",
	} {
		if err := validateHTTPSURL(raw); err != nil {
			t.Errorf("valid OIDC URL %q rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://identity.example.test",
		"https://localhost/realms/main",
		"https://sub.localhost/realms/main",
		"https://127.0.0.1/realms/main",
		"https://[::1]/realms/main",
		"https://10.0.0.1/realms/main",
		"https://172.16.0.1/realms/main",
		"https://192.168.1.1/realms/main",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/realms/main",
		"https://user:pass@identity.example.test/realms/main",
		"https://identity.example.test/realms?x=1",
	} {
		if err := validateHTTPSURL(raw); err == nil {
			t.Errorf("unsafe OIDC URL %q accepted", raw)
		}
	}
}

func TestSafeAuthnHTTPClientRejectsInternalTargets(t *testing.T) {
	client := newSafeAuthnHTTPClient(time.Second)
	for _, raw := range []string{
		"https://127.0.0.1:9/.well-known/openid-configuration",
		"https://[::1]:9/.well-known/openid-configuration",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/jwks",
	} {
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("safe authn client connected to internal target %q", raw)
		}
	}
}

func TestDiscoverOIDCRejectsInternalIssuer(t *testing.T) {
	for _, raw := range []string{
		"https://127.0.0.1/realms/main",
		"https://169.254.169.254",
		"https://localhost/realms/main",
		"http://identity.example.test",
	} {
		if _, err := DiscoverOIDC(context.Background(), raw, nil); err == nil {
			t.Errorf("DiscoverOIDC accepted unsafe issuer %q", raw)
		}
	}
}
