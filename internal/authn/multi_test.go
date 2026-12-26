package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestMultiAuthenticatorRoutingAndOpaqueFallback(t *testing.T) {
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iss1 := "https://idp-one.example.test"
	iss2 := "https://idp-two.example.test"

	makeJWTAuth := func(iss string, k *ecdsa.PrivateKey) *JWTAuthenticator {
		body, _ := json.Marshal(map[string]any{"keys": []any{jwkFromPublicKey(t, "k", "ES256", &k.PublicKey)}})
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, string(body)), nil
		})}
		a, err := NewJWTAuthenticator(JWTConfig{Issuer: iss, Audience: testAudience, JWKSURL: iss + "/jwks", HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	multi := NewMultiAuthenticator()
	if err := multi.Register(iss1, makeJWTAuth(iss1, k1), false); err != nil {
		t.Fatal(err)
	}
	if err := multi.Register(iss2, makeJWTAuth(iss2, k2), false); err != nil {
		t.Fatal(err)
	}
	opaqueClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(r, http.StatusOK, `{"active":true,"iss":"https://opaque.example.test","aud":"latticeve-api","sub":"opaque-user","exp":9999999999}`), nil
	})}
	introspector := newTestIntrospector(opaqueClient)
	introspector.issuer = "https://opaque.example.test"
	if err := multi.Register("https://opaque.example.test", introspector, true); err != nil {
		t.Fatal(err)
	}

	exp := time.Now().Add(time.Minute).Unix()
	tok1 := signTestJWT(t, "ES256", "k", "", map[string]any{"iss": iss1, "aud": testAudience, "sub": "u1", "exp": exp}, k1)
	p1, err := multi.Authenticate(context.Background(), "Bearer "+tok1)
	if err != nil || p1.Issuer != iss1 || p1.Subject != "u1" {
		t.Fatalf("iss1 auth = %#v err=%v", p1, err)
	}

	tok2 := signTestJWT(t, "ES256", "k", "", map[string]any{"iss": iss2, "aud": testAudience, "sub": "u2", "exp": exp}, k2)
	p2, err := multi.Authenticate(context.Background(), "Bearer "+tok2)
	if err != nil || p2.Issuer != iss2 || p2.Subject != "u2" {
		t.Fatalf("iss2 auth = %#v err=%v", p2, err)
	}

	// Unknown issuer fails closed without falling back to opaque introspectors.
	unknown := signTestJWT(t, "ES256", "k", "", map[string]any{"iss": "https://evil.example.test", "aud": testAudience, "sub": "u3", "exp": exp}, k1)
	if _, err := multi.Authenticate(context.Background(), "Bearer "+unknown); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown issuer err = %v", err)
	}

	// Opaque token routes to registered opaque authenticator.
	po, err := multi.Authenticate(context.Background(), "Bearer opaque-secret")
	if err != nil || po.Subject != "opaque-user" {
		t.Fatalf("opaque auth = %#v err=%v", po, err)
	}
}
