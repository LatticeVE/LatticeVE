package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type oidcProviderInput struct {
	Name         string   `json:"name"`
	DisplayName  string   `json:"display_name"`
	Preset       string   `json:"preset"`
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURL  string   `json:"redirect_url"`
	AuthURL      *string  `json:"auth_url"`
	TokenURL     *string  `json:"token_url"`
	JWKSURL      *string  `json:"jwks_url"`
	Scopes       []string `json:"scopes"`
	Enabled      *bool    `json:"enabled"`
}

func (in oidcProviderInput) spec() catalog.OIDCProviderSpec {
	s := catalog.OIDCProviderSpec{
		Name:         in.Name,
		DisplayName:  in.DisplayName,
		Preset:       in.Preset,
		Issuer:       in.Issuer,
		ClientID:     in.ClientID,
		ClientSecret: in.ClientSecret,
		RedirectURL:  in.RedirectURL,
		Scopes:       in.Scopes,
		Enabled:      in.Enabled,
	}
	if in.AuthURL != nil {
		s.AuthURL = *in.AuthURL
		s.AuthURLSet = true
	}
	if in.TokenURL != nil {
		s.TokenURL = *in.TokenURL
		s.TokenURLSet = true
	}
	if in.JWKSURL != nil {
		s.JWKSURL = *in.JWKSURL
		s.JWKSURLSet = true
	}
	return s
}

func listOIDCProviders(store catalog.OIDCProviders) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SSO/OIDC provider catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := store.ListOIDCProviders(r.Context())
		if err != nil {
			writeProblem(w, "OIDC provider catalog unavailable", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.OIDCProvider{}
		}
		writeJSON(w, http.StatusOK, struct {
			OIDCProviders []catalog.OIDCProvider `json:"oidc_providers"`
		}{items})
	}
}

func createOIDCProvider(store catalog.OIDCProviders, onChange func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SSO/OIDC provider catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var in oidcProviderInput
		if !decodeJSON(w, r, &in) {
			return
		}
		provider, err := store.CreateOIDCProvider(r.Context(), in.spec())
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid OIDC provider configuration", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "an OIDC provider with that name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "OIDC provider could not be created", http.StatusInternalServerError)
			return
		}
		if onChange != nil {
			if err := onChange(r.Context()); err != nil {
				writeProblem(w, "OIDC provider saved, but live reload failed", http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, http.StatusCreated, struct {
			OIDCProvider catalog.OIDCProvider `json:"oidc_provider"`
		}{provider})
	}
}

func updateOIDCProvider(store catalog.OIDCProviders, onChange func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SSO/OIDC provider catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		providerID := r.PathValue("providerID")
		var in oidcProviderInput
		if !decodeJSON(w, r, &in) {
			return
		}
		provider, err := store.UpdateOIDCProvider(r.Context(), providerID, in.spec())
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid OIDC provider configuration", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "OIDC provider not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "an OIDC provider with that name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "OIDC provider could not be updated", http.StatusInternalServerError)
			return
		}
		if onChange != nil {
			if err := onChange(r.Context()); err != nil {
				writeProblem(w, "OIDC provider updated, but live reload failed", http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, http.StatusOK, struct {
			OIDCProvider catalog.OIDCProvider `json:"oidc_provider"`
		}{provider})
	}
}

func deleteOIDCProvider(store catalog.OIDCProviders, onChange func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SSO/OIDC provider catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		providerID := r.PathValue("providerID")
		err := store.DeleteOIDCProvider(r.Context(), providerID)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid OIDC provider ID", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "OIDC provider not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "OIDC provider could not be deleted", http.StatusInternalServerError)
			return
		}
		if onChange != nil {
			if err := onChange(r.Context()); err != nil {
				writeProblem(w, "OIDC provider deleted, but live reload failed", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func testOIDCDiscovery(httpClient *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Issuer string `json:"issuer"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		doc, err := authn.DiscoverOIDC(ctx, in.Issuer, httpClient)
		if err != nil {
			if errors.Is(err, authn.ErrProviderUnavailable) {
				writeProblem(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			writeProblem(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Discovery catalog.OIDCDiscoveryResult `json:"discovery"`
		}{catalog.OIDCDiscoveryResult{
			Issuer:                doc.Issuer,
			AuthorizationEndpoint: doc.AuthorizationEndpoint,
			TokenEndpoint:         doc.TokenEndpoint,
			JWKSURI:               doc.JWKSURI,
		}})
	}
}
