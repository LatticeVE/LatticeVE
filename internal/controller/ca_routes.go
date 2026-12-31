package controller

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

func listAgentCAs(rotation catalog.AgentCARotation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rotation == nil {
			writeProblem(w, "host-agent CA rotation is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := rotation.ListAgentCAs(r.Context())
		if err != nil {
			writeProblem(w, "host-agent CA catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			CAs []catalog.AgentCARecord `json:"agent_cas"`
		}{items})
	}
}

func stageAgentCA(rotation catalog.AgentCARotation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rotation == nil {
			writeProblem(w, "host-agent CA rotation is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			CertificatePEM string `json:"certificate_pem"`
		}
		if !decodeJSONWithLimit(w, r, 64*1024, &input) {
			return
		}
		block, rest := pem.Decode([]byte(input.CertificatePEM))
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			writeProblem(w, "certificate_pem must contain exactly one PEM-encoded CA certificate", http.StatusBadRequest)
			return
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		now := time.Now()
		if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			writeProblem(w, "certificate must be a currently valid CA certificate with certificate-signing usage", http.StatusBadRequest)
			return
		}
		fp := sha256.Sum256(cert.Raw)
		rec, err := rotation.StageAgentCA(r.Context(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), fp[:], cert.NotAfter)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host-agent CA certificate is already active, retiring, or retired", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid host-agent CA certificate", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host-agent CA could not be staged", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			CA catalog.AgentCARecord `json:"agent_ca"`
		}{rec})
	}
}

func promoteAgentCA(rotation catalog.AgentCARotation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rotation == nil {
			writeProblem(w, "host-agent CA rotation is not configured", http.StatusServiceUnavailable)
			return
		}
		fp, ok := decodeCAFingerprint(w, r)
		if !ok {
			return
		}
		rec, err := rotation.PromoteAgentCA(r.Context(), fp)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "staged host-agent CA not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidState) {
			writeProblem(w, "host-agent CA must be in staged state to promote", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host-agent CA could not be promoted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			CA catalog.AgentCARecord `json:"agent_ca"`
		}{rec})
	}
}

func retireAgentCA(rotation catalog.AgentCARotation, tasks catalog.HostTasks, hub *ConsoleHub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rotation == nil {
			writeProblem(w, "host-agent CA rotation is not configured", http.StatusServiceUnavailable)
			return
		}
		fp, ok := decodeCAFingerprint(w, r)
		if !ok {
			return
		}
		rec, err := rotation.RetireAgentCA(r.Context(), fp)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host-agent CA not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "cannot retire the currently active host-agent CA", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host-agent CA could not be retired", http.StatusInternalServerError)
			return
		}
		if hub != nil && tasks != nil {
			hub.EvictInvalidAgents(r.Context(), tasks.VerifyHostCertificate)
		}
		writeJSON(w, http.StatusOK, struct {
			CA catalog.AgentCARecord `json:"agent_ca"`
		}{rec})
	}
}

func getAgentCABundle(tasks catalog.HostTasks, rotation catalog.AgentCARotation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil || rotation == nil {
			writeProblem(w, "host-agent CA bundle distribution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		err := tasks.VerifyHostCertificate(r.Context(), hostID, fingerprint)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host verification failed", http.StatusInternalServerError)
			return
		}
		bundle, err := rotation.TrustedAgentCABundle(r.Context())
		if err != nil {
			writeProblem(w, "CA bundle unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, bundle)
	}
}

func decodeCAFingerprint(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	var input struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decodeJSON(w, r, &input) {
		return nil, false
	}
	raw := strings.TrimSpace(input.Fingerprint)
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		writeProblem(w, "fingerprint must be a 64-character SHA-256 hex string", http.StatusBadRequest)
		return nil, false
	}
	return decoded, true
}
