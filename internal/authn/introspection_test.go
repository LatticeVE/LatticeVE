package authn

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer   = "https://identity.example.test"
	testAudience = "latticeve-api"
)

func TestAuthenticateIntrospectedUserAndService(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want Principal
	}{
		{"user string audience", `{"active":true,"iss":"https://identity.example.test","aud":"latticeve-api","sub":"user-1","exp":` + fmt.Sprint(time.Now().Add(time.Minute).Unix()) + `}`, Principal{Issuer: testIssuer, Subject: "user-1", Type: "user"}},
		{"user audience list", `{"active":true,"iss":"https://identity.example.test","aud":["other","latticeve-api"],"sub":"user-2","exp":` + fmt.Sprint(time.Now().Add(time.Minute).Unix()) + `}`, Principal{Issuer: testIssuer, Subject: "user-2", Type: "user"}},
		{"service client", `{"active":true,"iss":"https://identity.example.test","aud":"latticeve-api","client_id":"provisioner","exp":` + fmt.Sprint(time.Now().Add(time.Minute).Unix()) + `}`, Principal{Issuer: testIssuer, Subject: "provisioner", Type: "service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("unexpected request method or content type")
				}
				clientID, secret, ok := r.BasicAuth()
				if !ok || clientID != "client" || secret != "secret" {
					t.Errorf("introspection client authentication missing")
				}
				body, _ := io.ReadAll(r.Body)
				form, _ := url.ParseQuery(string(body))
				if form.Get("token") != "opaque-token" || form.Get("token_type_hint") != "access_token" {
					t.Errorf("unexpected introspection body: %s", body)
				}
				return jsonResponse(r, http.StatusOK, tc.body), nil
			})}
			i := newTestIntrospector(client)
			got, err := i.Authenticate(context.Background(), "Bearer opaque-token")
			if err != nil || got != tc.want {
				t.Fatalf("Authenticate = %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

func TestAuthenticateRejectsInactiveAndInvalidClaims(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"inactive", `{"active":false}`},
		{"issuer mismatch", fmt.Sprintf(`{"active":true,"iss":"https://wrong.test","aud":"%s","sub":"u","exp":%d}`, testAudience, now+60)},
		{"audience mismatch", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"wrong","sub":"u","exp":%d}`, testIssuer, now+60)},
		{"expired", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":"u","exp":%d}`, testIssuer, testAudience, now-1)},
		{"not yet valid", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":"u","exp":%d,"nbf":%d}`, testIssuer, testAudience, now+60, now+60)},
		{"missing expiration", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":"u"}`, testIssuer, testAudience)},
		{"missing identity", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","exp":%d}`, testIssuer, testAudience, now+60)},
		{"whitespace subject", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":"   ","exp":%d}`, testIssuer, testAudience, now+60)},
		{"whitespace client_id", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","client_id":" \t ","exp":%d}`, testIssuer, testAudience, now+60)},
		{"nul byte subject", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":"u\u00001","exp":%d}`, testIssuer, testAudience, now+60)},
		{"oversized subject", fmt.Sprintf(`{"active":true,"iss":"%s","aud":"%s","sub":%q,"exp":%d}`, testIssuer, testAudience, strings.Repeat("a", 513), now+60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, tc.body), nil
			})}
			if _, err := newTestIntrospector(client).Authenticate(context.Background(), "Bearer token"); err != ErrUnauthenticated {
				t.Fatalf("error = %v, want ErrUnauthenticated", err)
			}
		})
	}
}

func TestAuthenticateDistinguishesProviderFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"server error", http.StatusServiceUnavailable, "unavailable"},
		{"oversized response", http.StatusOK, strings.Repeat("x", maxResponseBytes+1)},
		{"malformed JSON", http.StatusOK, "{"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, tc.status, tc.body), nil
			})}
			if _, err := newTestIntrospector(client).Authenticate(context.Background(), "Bearer token"); err != ErrProviderUnavailable {
				t.Fatalf("error = %v, want ErrProviderUnavailable", err)
			}
		})
	}
}

func TestAuthenticateDoesNotFollowRedirects(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://attacker.example/collect"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})}
	if _, err := newTestIntrospector(client).Authenticate(context.Background(), "Bearer token"); err != ErrProviderUnavailable {
		t.Fatalf("error = %v, want provider unavailable", err)
	}
	if calls != 1 {
		t.Fatalf("transport called %d times, redirect should not be followed", calls)
	}
}

func TestParseBearerToken(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   string
	}{
		{"Bearer abc.def-123_~+/=", "abc.def-123_~+/="},
		{"bearer opaque", "opaque"},
		{"", ""}, {"Basic abc", ""}, {"Bearer a b", ""},
		{"Bearer bad=middle", ""}, {"Bearer =", ""},
	} {
		got, err := ParseBearerToken(tc.header)
		if tc.want == "" {
			if err != ErrUnauthenticated {
				t.Fatalf("ParseBearerToken(%q) error = %v", tc.header, err)
			}
		} else if err != nil || got != tc.want {
			t.Fatalf("ParseBearerToken(%q) = %q, %v", tc.header, got, err)
		}
	}
}

func TestNewIntrospectorRequiresHTTPSAndTrustConfig(t *testing.T) {
	for _, config := range []IntrospectionConfig{
		{Endpoint: "http://idp.example/introspect", Issuer: testIssuer, ClientID: "c", ClientSecret: "s", Audience: testAudience},
		{Endpoint: "https://idp.example/introspect", Issuer: "http://idp.example", ClientID: "c", ClientSecret: "s", Audience: testAudience},
		{Endpoint: "https://idp.example/introspect", Issuer: testIssuer, ClientID: "c", ClientSecret: "s"},
	} {
		if _, err := NewIntrospector(config); err == nil {
			t.Fatalf("invalid provider config accepted: %#v", config)
		}
	}
}

func newTestIntrospector(client *http.Client) *Introspector {
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Introspector{endpoint: "https://identity.example.test/introspect", clientID: "client", secret: "secret", issuer: testIssuer, audience: testAudience, client: client}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}
