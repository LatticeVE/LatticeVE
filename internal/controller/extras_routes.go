package controller

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func listAccounts(accounts catalog.Accounts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := accounts.ListAccounts(r.Context())
		if err != nil {
			writeProblem(w, "account catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Accounts []catalog.Account `json:"accounts"`
		}{items})
	}
}

func listJobs(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := projects.ListJobs(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "job catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Job) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Jobs       []catalog.Job `json:"jobs"`
			NextCursor string        `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getProjectQuotas(extras catalog.PlatformExtras) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if extras == nil {
			writeProblem(w, "quotas are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := extras.GetProjectQuotas(r.Context(), r.PathValue("projectID"))
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "quota usage unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Quotas []catalog.QuotaUsage `json:"quotas"`
		}{items})
	}
}

func listSSHKeys(extras catalog.PlatformExtras) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if extras == nil {
			writeProblem(w, "SSH keys are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := extras.ListSSHKeys(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "SSH key catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			SSHKeys []catalog.SSHKey `json:"ssh_keys"`
		}{items})
	}
}

func createSSHKey(extras catalog.PlatformExtras) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if extras == nil {
			writeProblem(w, "SSH keys are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid SSH key name is required", http.StatusBadRequest)
			return
		}
		item, privPEM, err := extras.CreateSSHKey(r.Context(), catalog.SSHKeySpec{
			ProjectID: r.PathValue("projectID"),
			Name:      name,
			PublicKey: input.PublicKey,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "SSH public key is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "SSH key name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "SSH key could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/ssh-keys/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			SSHKey        catalog.SSHKey `json:"ssh_key"`
			PrivateKeyPEM string         `json:"private_key_pem,omitempty"`
		}{item, privPEM})
	}
}

func deleteSSHKey(extras catalog.PlatformExtras) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if extras == nil {
			writeProblem(w, "SSH keys are not configured", http.StatusServiceUnavailable)
			return
		}
		keyID := r.PathValue("sshKeyID")
		if !catalog.ValidUUID(keyID) {
			writeProblem(w, "sshKeyID must be a UUID", http.StatusBadRequest)
			return
		}
		err := extras.DeleteSSHKey(r.Context(), r.PathValue("projectID"), keyID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "SSH key not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "SSH key could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listInvites(extras catalog.PlatformExtras, scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if extras == nil {
			writeProblem(w, "invites are not configured", http.StatusServiceUnavailable)
			return
		}
		scopeID := r.PathValue("projectID")
		if scope == "account" {
			scopeID = r.PathValue("accountID")
		}
		items, err := extras.ListInvites(r.Context(), scope, scopeID)
		if err != nil {
			writeProblem(w, "invite catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Invites []catalog.Invite `json:"invites"`
		}{items})
	}
}

func createInvite(extras catalog.PlatformExtras, scope string, smtpStore catalog.SMTPStore, sender MailSender, publicURL string) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if extras == nil {
			writeProblem(w, "invites are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Email          string `json:"email"`
			Role           string `json:"role"`
			ExpiresInHours int    `json:"expires_in_hours"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		scopeID := r.PathValue("projectID")
		if scope == "account" {
			scopeID = r.PathValue("accountID")
		}
		item, rawToken, err := extras.CreateInvite(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.InviteSpec{
				Scope:          scope,
				ScopeID:        scopeID,
				Email:          input.Email,
				Role:           input.Role,
				ExpiresInHours: input.ExpiresInHours,
			})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "valid email and role are required", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "scope not found or disabled", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "invite could not be persisted", http.StatusInternalServerError)
			return
		}
		var emailSent bool
		var emailErr string
		if smtpStore != nil && sender != nil {
			if cfg, cfgErr := smtpStore.LoadSMTPConfig(r.Context()); cfgErr == nil && cfg.Enabled && cfg.NotifyInvites {
				mailCtx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
				sendErr := sender.SendInvite(mailCtx, cfg, publicURL, item, rawToken)
				cancel()
				if sendErr != nil {
					log.Printf("invite email delivery failed: %v", sendErr)
					emailErr = "email delivery failed"
				} else {
					emailSent = true
				}
			}
		}
		writeJSON(w, http.StatusCreated, struct {
			Invite     catalog.Invite `json:"invite"`
			Token      string         `json:"token"`
			EmailSent  bool           `json:"email_sent"`
			EmailError string         `json:"email_error,omitempty"`
		}{item, rawToken, emailSent, emailErr})
	}
}

func revokeInvite(extras catalog.PlatformExtras, scope string) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if extras == nil {
			writeProblem(w, "invites are not configured", http.StatusServiceUnavailable)
			return
		}
		scopeID := r.PathValue("projectID")
		if scope == "account" {
			scopeID = r.PathValue("accountID")
		}
		inviteID := r.PathValue("inviteID")
		if !catalog.ValidUUID(inviteID) {
			writeProblem(w, "inviteID must be a UUID", http.StatusBadRequest)
			return
		}
		err := extras.RevokeInvite(r.Context(), scope, scopeID, inviteID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "pending invite not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "invite could not be revoked", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func acceptInvite(extras catalog.PlatformExtras) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if extras == nil {
			writeProblem(w, "invites are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Token string `json:"token"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.Token) == "" {
			writeProblem(w, "invite token is required", http.StatusBadRequest)
			return
		}
		invite, member, err := extras.AcceptInvite(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, input.Token)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invite token is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "invite not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "invite is already accepted, revoked, or expired", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "principal is disabled", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "invite could not be accepted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Invite catalog.Invite `json:"invite"`
			Member catalog.Member `json:"member"`
		}{invite, member})
	}
}
