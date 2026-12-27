package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func encryptSecret(key [32]byte, plaintext string) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

func decryptSecret(key [32]byte, blob []byte) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("encrypted secret is malformed")
	}
	nonce, ciphertext := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

var legacySecretKeyWarning sync.Once

func (c *Catalog) oidcSecretKey(ctx context.Context) ([32]byte, error) {
	if envKey := os.Getenv("LATTICEVE_SECRET_KEY"); envKey != "" {
		return sha256.Sum256([]byte(envKey)), nil
	}
	return [32]byte{}, catalog.ErrSecretKeyMissing
}

// oidcDecryptKey supports reading secrets encrypted by older releases that
// fell back to a cluster-ID-derived key. New encryptions always require
// LATTICEVE_SECRET_KEY.
func (c *Catalog) oidcDecryptKey(ctx context.Context) ([32]byte, error) {
	if envKey := os.Getenv("LATTICEVE_SECRET_KEY"); envKey != "" {
		return sha256.Sum256([]byte(envKey)), nil
	}
	var clusterID string
	err := c.pool.QueryRow(ctx, `SELECT cluster_id::text FROM latticeve.installation_identity WHERE singleton = true`).Scan(&clusterID)
	if err != nil {
		return [32]byte{}, err
	}
	legacySecretKeyWarning.Do(func() {
		log.Printf("warning: LATTICEVE_SECRET_KEY is not set; decrypting legacy secrets with the cluster-ID-derived fallback key")
	})
	return sha256.Sum256([]byte("latticeve-oidc-secret-v1:" + clusterID)), nil
}

func normalizeOIDCSpec(spec catalog.OIDCProviderSpec, requireSecret bool) (catalog.OIDCProviderSpec, string, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\t\x00") {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}
	displayName := strings.TrimSpace(spec.DisplayName)
	if displayName == "" {
		displayName = name
	}
	if len(displayName) > 128 || strings.ContainsRune(displayName, '\x00') {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}
	preset := strings.TrimSpace(spec.Preset)
	if preset == "" {
		preset = "oidc"
	}
	switch preset {
	case "oidc", "keycloak", "authentik", "okta", "google", "azure":
	default:
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}
	issuer := authn.NormalizeOIDCIssuer(spec.Issuer)
	clientID := strings.TrimSpace(spec.ClientID)
	clientSecret := strings.TrimSpace(spec.ClientSecret)
	redirectURL := strings.TrimSpace(spec.RedirectURL)
	authURL := strings.TrimSpace(spec.AuthURL)
	tokenURL := strings.TrimSpace(spec.TokenURL)
	jwksURL := strings.TrimSpace(spec.JWKSURL)

	if issuer == "" || clientID == "" || redirectURL == "" {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}
	if requireSecret && clientSecret == "" {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}

	checkSecret := clientSecret
	if checkSecret == "" {
		checkSecret = "placeholder-secret"
	}
	if err := authn.ValidateOIDCProviderConfig(authn.OIDCProviderConfig{
		Name:         name,
		Issuer:       issuer,
		ClientID:     clientID,
		ClientSecret: checkSecret,
		RedirectURL:  redirectURL,
		AuthURL:      authURL,
		TokenURL:     tokenURL,
		JWKSURL:      jwksURL,
	}); err != nil {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}
	if redir, err := url.Parse(redirectURL); err != nil || redir.Scheme == "" || redir.Host == "" {
		return catalog.OIDCProviderSpec{}, "", catalog.ErrInvalidSpecification
	}

	scopes := make([]string, 0, len(spec.Scopes))
	for _, s := range spec.Scopes {
		for _, tok := range strings.Fields(s) {
			if tok != "" {
				scopes = append(scopes, tok)
			}
		}
	}
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}

	out := catalog.OIDCProviderSpec{
		Name:         name,
		DisplayName:  displayName,
		Preset:       preset,
		Issuer:       issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		AuthURL:      authURL,
		TokenURL:     tokenURL,
		JWKSURL:      jwksURL,
		Scopes:       scopes,
		Enabled:      spec.Enabled,
	}
	return out, strings.Join(scopes, " "), nil
}

func scanOIDCProvider(row pgx.Row) (catalog.OIDCProvider, error) {
	var p catalog.OIDCProvider
	var scopesRaw string
	var secretLen int
	err := row.Scan(
		&p.ID, &p.Name, &p.DisplayName, &p.Preset, &p.Issuer, &p.ClientID,
		&secretLen, &p.RedirectURL, &p.AuthURL, &p.TokenURL, &p.JWKSURL,
		&scopesRaw, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	p.HasClientSecret = secretLen > 0
	p.Scopes = strings.Fields(scopesRaw)
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid", "profile", "email"}
	}
	return p, nil
}

const oidcProviderColumns = `id, name, display_name, preset, issuer, client_id, octet_length(client_secret_enc), redirect_url, auth_url, token_url, jwks_url, scopes, enabled, created_at, updated_at`

func (c *Catalog) ListOIDCProviders(ctx context.Context) ([]catalog.OIDCProvider, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+oidcProviderColumns+` FROM latticeve.oidc_providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []catalog.OIDCProvider
	for rows.Next() {
		p, err := scanOIDCProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateOIDCProvider(ctx context.Context, spec catalog.OIDCProviderSpec) (catalog.OIDCProvider, error) {
	norm, scopesStr, err := normalizeOIDCSpec(spec, true)
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	key, err := c.oidcSecretKey(ctx)
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	encSecret, err := encryptSecret(key, norm.ClientSecret)
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	enabled := true
	if norm.Enabled != nil {
		enabled = *norm.Enabled
	}
	p, err := scanOIDCProvider(c.pool.QueryRow(ctx, `
		INSERT INTO latticeve.oidc_providers (
			id, name, display_name, preset, issuer, client_id, client_secret_enc,
			redirect_url, auth_url, token_url, jwks_url, scopes, enabled
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+oidcProviderColumns,
		id, norm.Name, norm.DisplayName, norm.Preset, norm.Issuer, norm.ClientID, encSecret,
		norm.RedirectURL, norm.AuthURL, norm.TokenURL, norm.JWKSURL, scopesStr, enabled,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.OIDCProvider{}, catalog.ErrConflict
		}
		return catalog.OIDCProvider{}, err
	}
	return p, nil
}

func (c *Catalog) UpdateOIDCProvider(ctx context.Context, providerID string, spec catalog.OIDCProviderSpec) (catalog.OIDCProvider, error) {
	if !catalog.ValidUUID(providerID) {
		return catalog.OIDCProvider{}, catalog.ErrInvalidSpecification
	}
	var curName, curDisplay, curPreset, curIssuer, curClientID, curRedirect, curAuth, curToken, curJWKS, curScopes string
	var curSecretEnc []byte
	var curEnabled bool
	err := c.pool.QueryRow(ctx, `
		SELECT name, display_name, preset, issuer, client_id, client_secret_enc, redirect_url, auth_url, token_url, jwks_url, scopes, enabled
		FROM latticeve.oidc_providers WHERE id = $1`, providerID).
		Scan(&curName, &curDisplay, &curPreset, &curIssuer, &curClientID, &curSecretEnc, &curRedirect, &curAuth, &curToken, &curJWKS, &curScopes, &curEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.OIDCProvider{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.OIDCProvider{}, err
	}

	merged := spec
	if strings.TrimSpace(merged.Name) == "" {
		merged.Name = curName
	}
	if strings.TrimSpace(merged.DisplayName) == "" {
		merged.DisplayName = curDisplay
	}
	if strings.TrimSpace(merged.Preset) == "" {
		merged.Preset = curPreset
	}
	if strings.TrimSpace(merged.Issuer) == "" {
		merged.Issuer = curIssuer
	}
	if strings.TrimSpace(merged.ClientID) == "" {
		merged.ClientID = curClientID
	}
	if strings.TrimSpace(merged.RedirectURL) == "" {
		merged.RedirectURL = curRedirect
	}
	if merged.AuthURL == "" && spec.AuthURL == "" && spec.Issuer == "" {
		merged.AuthURL = curAuth
	}
	if merged.TokenURL == "" && spec.TokenURL == "" && spec.Issuer == "" {
		merged.TokenURL = curToken
	}
	if merged.JWKSURL == "" && spec.JWKSURL == "" && spec.Issuer == "" {
		merged.JWKSURL = curJWKS
	}
	if len(merged.Scopes) == 0 {
		merged.Scopes = strings.Fields(curScopes)
	}
	enabled := curEnabled
	if merged.Enabled != nil {
		enabled = *merged.Enabled
	}

	norm, scopesStr, err := normalizeOIDCSpec(merged, false)
	if err != nil {
		return catalog.OIDCProvider{}, err
	}
	secretEnc := curSecretEnc
	if norm.ClientSecret != "" {
		key, err := c.oidcSecretKey(ctx)
		if err != nil {
			return catalog.OIDCProvider{}, err
		}
		secretEnc, err = encryptSecret(key, norm.ClientSecret)
		if err != nil {
			return catalog.OIDCProvider{}, err
		}
	}

	p, err := scanOIDCProvider(c.pool.QueryRow(ctx, `
		UPDATE latticeve.oidc_providers
		SET name=$2, display_name=$3, preset=$4, issuer=$5, client_id=$6, client_secret_enc=$7,
		    redirect_url=$8, auth_url=$9, token_url=$10, jwks_url=$11, scopes=$12, enabled=$13, updated_at=now()
		WHERE id = $1
		RETURNING `+oidcProviderColumns,
		providerID, norm.Name, norm.DisplayName, norm.Preset, norm.Issuer, norm.ClientID, secretEnc,
		norm.RedirectURL, norm.AuthURL, norm.TokenURL, norm.JWKSURL, scopesStr, enabled,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.OIDCProvider{}, catalog.ErrNotFound
	}
	if err != nil {
		if isUniqueViolation(err) {
			return catalog.OIDCProvider{}, catalog.ErrConflict
		}
		return catalog.OIDCProvider{}, err
	}
	return p, nil
}

func (c *Catalog) DeleteOIDCProvider(ctx context.Context, providerID string) error {
	if !catalog.ValidUUID(providerID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.oidc_providers WHERE id = $1`, providerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) LoadEnabledOIDCProviderConfigs(ctx context.Context) ([]authn.OIDCProviderConfig, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT name, issuer, client_id, client_secret_enc, redirect_url, auth_url, token_url, jwks_url, scopes
		FROM latticeve.oidc_providers WHERE enabled = true ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type rawRow struct {
		name, issuer, clientID, redirectURL, authURL, tokenURL, jwksURL, scopes string
		secretEnc                                                               []byte
	}
	var rawRows []rawRow
	for rows.Next() {
		var r rawRow
		if err := rows.Scan(&r.name, &r.issuer, &r.clientID, &r.secretEnc, &r.redirectURL, &r.authURL, &r.tokenURL, &r.jwksURL, &r.scopes); err != nil {
			return nil, err
		}
		rawRows = append(rawRows, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(rawRows) == 0 {
		return nil, nil
	}
	key, err := c.oidcDecryptKey(ctx)
	if err != nil {
		return nil, err
	}
	configs := make([]authn.OIDCProviderConfig, 0, len(rawRows))
	for _, r := range rawRows {
		secret, err := decryptSecret(key, r.secretEnc)
		if err != nil {
			return nil, err
		}
		configs = append(configs, authn.OIDCProviderConfig{
			Name:         r.name,
			Issuer:       r.issuer,
			ClientID:     r.clientID,
			ClientSecret: secret,
			RedirectURL:  r.redirectURL,
			AuthURL:      r.authURL,
			TokenURL:     r.tokenURL,
			JWKSURL:      r.jwksURL,
			Scopes:       strings.Fields(r.scopes),
		})
	}
	return configs, nil
}
