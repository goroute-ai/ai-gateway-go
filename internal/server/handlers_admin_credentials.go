package server

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) handleAdminCreateCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgID     string              `json:"org_id"`
		Provider  domain.ProviderType `json:"provider"`
		Name      string              `json:"name"`
		BaseURL   string              `json:"base_url"`
		APIKey    string              `json:"api_key"`
		Headers   map[string]string   `json:"headers,omitempty"`
		ExpiresAt *time.Time          `json:"expires_at,omitempty"`
	}
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	req.OrgID = resolveScopedOrgID(r, req.OrgID)
	op, ok := s.authorizeAdmin(w, r, req.OrgID, true)
	if !ok {
		return
	}
	cred, err := s.credentialService().CreateCredential(r.Context(), op, controlplane.CreateCredentialInput{
		OrgID:     req.OrgID,
		Provider:  req.Provider,
		Name:      req.Name,
		BaseURL:   req.BaseURL,
		APIKey:    req.APIKey,
		Headers:   req.Headers,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

func (s *GatewayServer) handleAdminListCredentials(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}
	creds, err := s.credentialService().ListCredentials(r.Context(), orgID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, creds)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}

func (s *GatewayServer) handleAdminRotateCredential(w http.ResponseWriter, r *http.Request) {
	credID := chi.URLParam(r, "credID")
	var req struct {
		NewAPIKey string     `json:"api_key"`
		BaseURL   string     `json:"base_url,omitempty"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	cred, err := s.credentialService().GetCredential(r.Context(), credID)
	if err != nil || cred == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Message: "Credential not found"})
		return
	}
	op, ok := s.authorizeAdmin(w, r, cred.OrgID, true)
	if !ok {
		return
	}
	rotated, err := s.credentialService().RotateCredential(r.Context(), op, cred, controlplane.RotateCredentialInput{
		NewAPIKey: req.NewAPIKey,
		BaseURL:   req.BaseURL,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rotated)
}

func (s *GatewayServer) handleAdminValidateCredential(w http.ResponseWriter, r *http.Request) {
	credID := chi.URLParam(r, "credID")
	cred, err := s.credentialService().GetCredential(r.Context(), credID)
	if err != nil || cred == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Message: "Credential not found"})
		return
	}
	op, ok := s.authorizeAdmin(w, r, cred.OrgID, true)
	if !ok {
		return
	}
	res, err := s.credentialService().ValidateCredential(r.Context(), op, cred)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleAdminPreflightValidateCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgID    string              `json:"org_id,omitempty"`
		Provider domain.ProviderType `json:"provider"`
		APIKey   string              `json:"api_key"`
		BaseURL  string              `json:"base_url,omitempty"`
		Headers  map[string]string   `json:"headers,omitempty"`
	}
	if err := decodeAdminJSON(w, r, &req); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()})
		return
	}
	op, ok := s.authorizeAdmin(w, r, resolveScopedOrgID(r, req.OrgID), true)
	if !ok {
		return
	}
	res, err := s.credentialService().PreflightValidateCredential(r.Context(), op, controlplane.PreflightCredentialInput{
		Provider: req.Provider,
		APIKey:   req.APIKey,
		BaseURL:  req.BaseURL,
		Headers:  req.Headers,
	})
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
