package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryOIDCStore struct {
	mu     sync.Mutex
	states map[string]OIDCState
}

func newMemoryOIDCStore() *memoryOIDCStore {
	return &memoryOIDCStore{states: make(map[string]OIDCState)}
}

func (s *memoryOIDCStore) SaveOIDCState(_ context.Context, stateHash []byte, state OIDCState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[string(stateHash)] = state
	return nil
}

func (s *memoryOIDCStore) ConsumeOIDCState(_ context.Context, stateHash []byte) (OIDCState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[string(stateHash)]
	if !ok {
		return OIDCState{}, errors.New("not found")
	}
	delete(s.states, string(stateHash))
	if time.Now().After(st.ExpiresAt) {
		return OIDCState{}, errors.New("expired")
	}
	return st, nil
}

func TestOIDCAuthorizationCodePKCEFlow(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwksJSON, _ := json.Marshal(map[string]any{"keys": []any{jwkFromPublicKey(t, "oidc-k1", "ES256", &key.PublicKey)}})

	var capturedNonce string
	var capturedChallenge string
	var returnBadNonce bool
	var multiAudNoAZP bool

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case testIssuer + "/.well-known/openid-configuration":
			doc, _ := json.Marshal(map[string]string{
				"issuer":                 testIssuer,
				"authorization_endpoint": testIssuer + "/authorize",
				"token_endpoint":         testIssuer + "/token",
				"jwks_uri":               testIssuer + "/jwks",
			})
			return jsonResponse(r, http.StatusOK, string(doc)), nil
		case testIssuer + "/jwks":
			return jsonResponse(r, http.StatusOK, string(jwksJSON)), nil
		case testIssuer + "/token":
			body, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(body))
			sum := sha256.Sum256([]byte(form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != capturedChallenge {
				t.Fatalf("PKCE code_verifier mismatch")
			}
			nonce := capturedNonce
			if returnBadNonce {
				nonce = "wrong-nonce"
			}
			var aud any = "latticeve-ui"
			claims := map[string]any{
				"iss":   testIssuer,
				"aud":   aud,
				"sub":   "alice",
				"nonce": nonce,
				"exp":   time.Now().Add(5 * time.Minute).Unix(),
			}
			if multiAudNoAZP {
				claims["aud"] = []string{"latticeve-ui", "other-client"}
			}
			idToken := signTestJWT(t, "ES256", "oidc-k1", "JWT", claims, key)
			respJSON, _ := json.Marshal(map[string]string{"id_token": idToken})
			return jsonResponse(r, http.StatusOK, string(respJSON)), nil
		default:
			return jsonResponse(r, http.StatusNotFound, ""), nil
		}
	})}

	store := newMemoryOIDCStore()
	mgr, err := NewOIDCManager([]OIDCProviderConfig{{
		Name:         "corp",
		Issuer:       testIssuer,
		ClientID:     "latticeve-ui",
		ClientSecret: "ui-secret",
		RedirectURL:  "https://latticeve.example/auth/callback",
		HTTPClient:   client,
	}}, store)
	if err != nil {
		t.Fatal(err)
	}

	// Reject open redirects, including browser-normalized control characters.
	for _, redirect := range []string{"//evil.example", "/\t/evil.example", "/\x0b/evil.example", "/\\evil.example", "/%09/evil.example"} {
		if _, _, err := mgr.BeginLogin(context.Background(), "corp", redirect); err == nil {
			t.Fatalf("accepted open redirect path %q", redirect)
		}
	}

	authURL, rawState, err := mgr.BeginLogin(context.Background(), "corp", "/projects")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	capturedNonce = q.Get("nonce")
	capturedChallenge = q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || q.Get("state") != rawState {
		t.Fatalf("unexpected authorize query: %v", q)
	}

	principal, redir, err := mgr.CompleteLogin(context.Background(), rawState, "auth-code-1")
	if err != nil || principal.Issuer != testIssuer || principal.Subject != "alice" || redir != "/projects" {
		t.Fatalf("CompleteLogin = %#v redir=%q err=%v", principal, redir, err)
	}

	// State replay fails.
	if _, _, err := mgr.CompleteLogin(context.Background(), rawState, "auth-code-1"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("replayed state err = %v, want ErrUnauthenticated", err)
	}

	// Nonce mismatch fails.
	authURL2, rawState2, err := mgr.BeginLogin(context.Background(), "corp", "/")
	if err != nil {
		t.Fatal(err)
	}
	u2, _ := url.Parse(authURL2)
	capturedNonce = u2.Query().Get("nonce")
	capturedChallenge = u2.Query().Get("code_challenge")
	returnBadNonce = true
	if _, _, err := mgr.CompleteLogin(context.Background(), rawState2, "auth-code-2"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("nonce mismatch err = %v", err)
	}
	returnBadNonce = false

	// Multi-audience without azp fails.
	authURL3, rawState3, err := mgr.BeginLogin(context.Background(), "corp", "/")
	if err != nil {
		t.Fatal(err)
	}
	u3, _ := url.Parse(authURL3)
	capturedNonce = u3.Query().Get("nonce")
	capturedChallenge = u3.Query().Get("code_challenge")
	multiAudNoAZP = true
	if _, _, err := mgr.CompleteLogin(context.Background(), rawState3, "auth-code-3"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("multi-aud without azp err = %v", err)
	}
}

func TestDiscoverOIDCNormalizationAndErrors(t *testing.T) {
	validDoc, _ := json.Marshal(map[string]string{
		"issuer":                 testIssuer,
		"authorization_endpoint": testIssuer + "/authorize",
		"token_endpoint":         testIssuer + "/token",
		"jwks_uri":               testIssuer + "/jwks",
	})

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case testIssuer + "/.well-known/openid-configuration":
			return jsonResponse(r, http.StatusOK, string(validDoc)), nil
		case "https://redirect.example/.well-known/openid-configuration":
			resp := jsonResponse(r, http.StatusFound, "redirecting")
			resp.Header.Set("Location", "https://login.example/auth?secret=1&token=abc")
			return resp, nil
		case "https://missing.example/.well-known/openid-configuration":
			return jsonResponse(r, http.StatusNotFound, "not found"), nil
		case "https://badjson.example/.well-known/openid-configuration":
			return jsonResponse(r, http.StatusOK, "<html>not json</html>"), nil
		case "https://mismatch.example/.well-known/openid-configuration":
			return jsonResponse(r, http.StatusOK, string(validDoc)), nil
		default:
			return jsonResponse(r, http.StatusNotFound, ""), nil
		}
	})}

	for _, rawIssuer := range []string{
		testIssuer,
		testIssuer + "/",
		testIssuer + "/.well-known/openid-configuration",
	} {
		doc, err := DiscoverOIDC(context.Background(), rawIssuer, client)
		if err != nil {
			t.Fatalf("DiscoverOIDC(%q) unexpected error: %v", rawIssuer, err)
		}
		if doc.Issuer != testIssuer {
			t.Fatalf("DiscoverOIDC(%q) issuer = %q, want %q", rawIssuer, doc.Issuer, testIssuer)
		}
	}

	_, err := DiscoverOIDC(context.Background(), "https://redirect.example", client)
	if !errors.Is(err, ErrProviderUnavailable) || !strings.Contains(err.Error(), "HTTP 302 redirect to https://login.example/auth") || strings.Contains(err.Error(), "secret=1") {
		t.Fatalf("redirect error = %v", err)
	}

	_, err = DiscoverOIDC(context.Background(), "https://missing.example", client)
	if !errors.Is(err, ErrProviderUnavailable) || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("404 error = %v", err)
	}

	_, err = DiscoverOIDC(context.Background(), "https://badjson.example", client)
	if !errors.Is(err, ErrProviderUnavailable) || !strings.Contains(err.Error(), "did not return valid JSON metadata") {
		t.Fatalf("bad json error = %v", err)
	}

	_, err = DiscoverOIDC(context.Background(), "https://mismatch.example", client)
	if err == nil || errors.Is(err, ErrProviderUnavailable) || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("mismatch error = %v", err)
	}
}
