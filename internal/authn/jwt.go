package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type JWTConfig struct {
	Issuer        string
	Audience      string
	JWKSURL       string
	HTTPClient    *http.Client
	KeySet        *JWKSKeySet
	Now           func() time.Time
	AllowLoopback bool
}

type JWTAuthenticator struct {
	issuer        string
	audience      string
	keySet        *JWKSKeySet
	now           func() time.Time
	allowLoopback bool
}

func NewJWTAuthenticator(config JWTConfig) (*JWTAuthenticator, error) {
	if err := validateHTTPSURLWithLoopback(config.Issuer, config.AllowLoopback); err != nil {
		return nil, errors.New("trusted issuer must be an explicit HTTPS URL")
	}
	if strings.TrimSpace(config.Audience) == "" {
		return nil, errors.New("API audience is required")
	}
	keySet := config.KeySet
	if keySet == nil {
		var err error
		keySet, err = newJWKSKeySet(config.JWKSURL, config.HTTPClient, config.AllowLoopback)
		if err != nil {
			return nil, err
		}
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &JWTAuthenticator{
		issuer:        config.Issuer,
		audience:      config.Audience,
		keySet:        keySet,
		now:           now,
		allowLoopback: config.AllowLoopback,
	}, nil
}

func (a *JWTAuthenticator) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	token, err := ParseBearerToken(authorization)
	if err != nil {
		return Principal{}, err
	}
	header, claims, err := verifyJWT(ctx, token, a.keySet)
	if err != nil {
		return Principal{}, err
	}
	// Never accept an OIDC ID token as an API bearer access token.
	if strings.EqualFold(header.Typ, "id+jwt") || claims.Nonce != "" {
		return Principal{}, ErrUnauthenticated
	}
	now := a.now()
	if claims.Issuer != a.issuer || !claims.Audience.contains(a.audience) ||
		claims.ExpiresAt == 0 || !now.Before(time.Unix(claims.ExpiresAt, 0)) ||
		(claims.NotBefore != 0 && now.Before(time.Unix(claims.NotBefore, 0))) {
		return Principal{}, ErrUnauthenticated
	}
	principal := Principal{Issuer: claims.Issuer, Subject: claims.Subject, Type: "user"}
	if principal.Subject == "" {
		if claims.ClientID == "" {
			return Principal{}, ErrUnauthenticated
		}
		principal.Subject, principal.Type = claims.ClientID, "service"
	}
	if !validSubject(principal.Subject) {
		return Principal{}, ErrUnauthenticated
	}
	return principal, nil
}

func verifyIDToken(ctx context.Context, token string, keySet *JWKSKeySet, issuer, clientID, expectedNonce string, now time.Time) (Principal, error) {
	_, claims, err := verifyJWT(ctx, token, keySet)
	if err != nil {
		return Principal{}, err
	}
	if claims.Issuer != issuer || !claims.Audience.contains(clientID) ||
		claims.ExpiresAt == 0 || !now.Before(time.Unix(claims.ExpiresAt, 0)) ||
		(claims.NotBefore != 0 && now.Before(time.Unix(claims.NotBefore, 0))) {
		return Principal{}, ErrUnauthenticated
	}
	if len(claims.Audience) > 1 && claims.AuthorizedParty != clientID {
		return Principal{}, ErrUnauthenticated
	}
	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return Principal{}, ErrUnauthenticated
	}
	if !validSubject(claims.Subject) {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Issuer: claims.Issuer, Subject: claims.Subject, Type: "user"}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Issuer          string     `json:"iss"`
	Audience        stringList `json:"aud"`
	Subject         string     `json:"sub"`
	ClientID        string     `json:"client_id"`
	AuthorizedParty string     `json:"azp"`
	Nonce           string     `json:"nonce"`
	ExpiresAt       int64      `json:"exp"`
	NotBefore       int64      `json:"nbf"`
}

func verifyJWT(ctx context.Context, token string, keySet *JWKSKeySet) (jwtHeader, jwtClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	if !supportedJWTAlg(header.Alg) || strings.TrimSpace(header.Kid) == "" {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	key, err := keySet.Key(ctx, header.Kid)
	if err != nil {
		if errors.Is(err, ErrProviderUnavailable) {
			return jwtHeader{}, jwtClaims{}, ErrProviderUnavailable
		}
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	if key.Alg != "" && key.Alg != header.Alg {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(header.Alg, key.PublicKey, signingInput, sigBytes); err != nil {
		return jwtHeader{}, jwtClaims{}, ErrUnauthenticated
	}
	return header, claims, nil
}

func supportedJWTAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA":
		return true
	default:
		return false
	}
}

func verifyJWTSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return ErrUnauthenticated
		}
		hash := hashForAlg(alg)
		h := hash.New()
		h.Write(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, hash, h.Sum(nil), sig)
	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return ErrUnauthenticated
		}
		wantCurve, coordLen := ecCurveForAlg(alg)
		if ecPub.Curve != wantCurve || len(sig) != 2*coordLen {
			return ErrUnauthenticated
		}
		hash := hashForAlg(alg)
		h := hash.New()
		h.Write(signingInput)
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
			return ErrUnauthenticated
		}
		return nil
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return ErrUnauthenticated
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return ErrUnauthenticated
		}
		return nil
	default:
		return ErrUnauthenticated
	}
}

func hashForAlg(alg string) crypto.Hash {
	switch alg {
	case "RS256", "ES256":
		return crypto.SHA256
	case "RS384", "ES384":
		return crypto.SHA384
	case "RS512", "ES512":
		return crypto.SHA512
	default:
		return 0
	}
}

func ecCurveForAlg(alg string) (elliptic.Curve, int) {
	switch alg {
	case "ES256":
		return elliptic.P256(), 32
	case "ES384":
		return elliptic.P384(), 48
	case "ES512":
		return elliptic.P521(), 66
	default:
		return nil, 0
	}
}

func validSubject(subject string) bool {
	return utf8.ValidString(subject) && strings.TrimSpace(subject) != "" && !strings.ContainsRune(subject, '\x00') && len(subject) <= 512
}
