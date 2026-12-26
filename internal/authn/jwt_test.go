package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, alg, kid, typ string, claims map[string]any, key crypto.Signer) string {
	t.Helper()
	hdr := map[string]string{"alg": alg, "kid": kid}
	if typ != "" {
		hdr["typ"] = typ
	}
	hJSON, _ := json.Marshal(hdr)
	pJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hJSON) + "." + base64.RawURLEncoding.EncodeToString(pJSON)

	var sig []byte
	switch alg {
	case "RS256":
		h := crypto.SHA256.New()
		h.Write([]byte(input))
		s, err := key.Sign(rand.Reader, h.Sum(nil), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case "ES256":
		ecKey := key.(*ecdsa.PrivateKey)
		h := crypto.SHA256.New()
		h.Write([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, h.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "EdDSA":
		edKey := key.(ed25519.PrivateKey)
		sig = ed25519.Sign(edKey, []byte(input))
	case "none":
		sig = []byte("sig")
	default:
		t.Fatalf("unsupported test alg %s", alg)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func jwkFromPublicKey(t *testing.T, kid, alg string, pub crypto.PublicKey) map[string]any {
	t.Helper()
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return map[string]any{
			"kty": "RSA", "use": "sig", "kid": kid, "alg": alg,
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}
	case *ecdsa.PublicKey:
		coordLen := (k.Curve.Params().BitSize + 7) / 8
		xb, yb := make([]byte, coordLen), make([]byte, coordLen)
		k.X.FillBytes(xb)
		k.Y.FillBytes(yb)
		return map[string]any{
			"kty": "EC", "use": "sig", "kid": kid, "alg": alg, "crv": k.Curve.Params().Name,
			"x": base64.RawURLEncoding.EncodeToString(xb),
			"y": base64.RawURLEncoding.EncodeToString(yb),
		}
	case ed25519.PublicKey:
		return map[string]any{
			"kty": "OKP", "use": "sig", "kid": kid, "alg": alg, "crv": "Ed25519",
			"x": base64.RawURLEncoding.EncodeToString(k),
		}
	default:
		t.Fatalf("unsupported key type %T", pub)
		return nil
	}
}

func TestJWTAuthenticatorAlgorithmsAndClaims(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwksBody, _ := json.Marshal(map[string]any{
		"keys": []any{
			jwkFromPublicKey(t, "rsa-1", "RS256", &rsaKey.PublicKey),
			jwkFromPublicKey(t, "ec-1", "ES256", &ecKey.PublicKey),
			jwkFromPublicKey(t, "ed-1", "EdDSA", edPub),
		},
	})

	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(r, http.StatusOK, string(jwksBody)), nil
	})}
	auth, err := NewJWTAuthenticator(JWTConfig{
		Issuer:     testIssuer,
		Audience:   testAudience,
		JWKSURL:    "https://identity.example.test/.well-known/jwks.json",
		HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	baseClaims := func() map[string]any {
		return map[string]any{"iss": testIssuer, "aud": testAudience, "sub": "user-1", "exp": now + 300}
	}

	for _, tc := range []struct {
		name string
		alg  string
		kid  string
		key  crypto.Signer
	}{
		{"RS256", "RS256", "rsa-1", rsaKey},
		{"ES256", "ES256", "ec-1", ecKey},
		{"EdDSA", "EdDSA", "ed-1", edKey},
	} {
		tok := signTestJWT(t, tc.alg, tc.kid, "at+jwt", baseClaims(), tc.key)
		p, err := auth.Authenticate(context.Background(), "Bearer "+tok)
		if err != nil || p.Subject != "user-1" || p.Issuer != testIssuer || p.Type != "user" {
			t.Fatalf("%s failed: principal=%#v err=%v", tc.name, p, err)
		}
	}

	// Reject tampered signature, alg=none, wrong issuer/audience, expired, future nbf, ID tokens, unknown kid.
	validRSA := signTestJWT(t, "RS256", "rsa-1", "at+jwt", baseClaims(), rsaKey)
	tampered := validRSA[:len(validRSA)-2] + "aa"
	if _, err := auth.Authenticate(context.Background(), "Bearer "+tampered); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("tampered token err = %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), "Bearer "+signTestJWT(t, "none", "rsa-1", "", baseClaims(), rsaKey)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("alg=none err = %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), "Bearer "+signTestJWT(t, "RS256", "missing-kid", "", baseClaims(), rsaKey)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown kid err = %v", err)
	}

	idTokenClaims := baseClaims()
	idTokenClaims["nonce"] = "abc"
	if _, err := auth.Authenticate(context.Background(), "Bearer "+signTestJWT(t, "RS256", "rsa-1", "id+jwt", idTokenClaims, rsaKey)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ID token accepted as API bearer token: %v", err)
	}

	expired := baseClaims()
	expired["exp"] = now - 5
	if _, err := auth.Authenticate(context.Background(), "Bearer "+signTestJWT(t, "RS256", "rsa-1", "", expired, rsaKey)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired token err = %v", err)
	}

	futureNBF := baseClaims()
	futureNBF["nbf"] = now + 120
	if _, err := auth.Authenticate(context.Background(), "Bearer "+signTestJWT(t, "RS256", "rsa-1", "", futureNBF, rsaKey)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("future nbf token err = %v", err)
	}
}

func TestJWKSKeyRotationAndOutageFallback(t *testing.T) {
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	var phase atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch phase.Load() {
		case 0:
			body, _ := json.Marshal(map[string]any{"keys": []any{jwkFromPublicKey(t, "k1", "ES256", &k1.PublicKey)}})
			return jsonResponse(r, http.StatusOK, string(body)), nil
		case 1:
			body, _ := json.Marshal(map[string]any{"keys": []any{
				jwkFromPublicKey(t, "k1", "ES256", &k1.PublicKey),
				jwkFromPublicKey(t, "k2", "ES256", &k2.PublicKey),
			}})
			return jsonResponse(r, http.StatusOK, string(body)), nil
		default:
			return jsonResponse(r, http.StatusServiceUnavailable, "down"), nil
		}
	})}
	ks, err := NewJWKSKeySet("https://identity.example.test/jwks.json", client)
	if err != nil {
		t.Fatal(err)
	}
	ks.missCooldown = 0
	auth, err := NewJWTAuthenticator(JWTConfig{Issuer: testIssuer, Audience: testAudience, KeySet: ks})
	if err != nil {
		t.Fatal(err)
	}

	claims := map[string]any{"iss": testIssuer, "aud": testAudience, "sub": "u1", "exp": time.Now().Add(time.Minute).Unix()}
	tok1 := signTestJWT(t, "ES256", "k1", "", claims, k1)
	if _, err := auth.Authenticate(context.Background(), "Bearer "+tok1); err != nil {
		t.Fatalf("k1 before rotation: %v", err)
	}

	// Rotate to k2.
	phase.Store(1)
	tok2 := signTestJWT(t, "ES256", "k2", "", claims, k2)
	if _, err := auth.Authenticate(context.Background(), "Bearer "+tok2); err != nil {
		t.Fatalf("k2 after rotation: %v", err)
	}

	// Outage falls back to last-known-good keys.
	phase.Store(2)
	ks.fetchedAt = time.Now().Add(-time.Hour)
	if _, err := auth.Authenticate(context.Background(), "Bearer "+tok2); err != nil {
		t.Fatalf("last-known-good fallback failed: %v", err)
	}
}
