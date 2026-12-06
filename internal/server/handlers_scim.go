package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/scim"
)

func (s *GatewayServer) scimConfig() scim.Config {
	if s == nil || s.cfg == nil {
		return scim.Config{StrictSCIMRoles: true}
	}
	return scim.Config{
		DefaultOrgID:    s.cfg.Auth.DefaultOrgID,
		StrictSCIMRoles: s.cfg.Security.IsStrictSCIMRoles(),
	}
}

func (s *GatewayServer) newSCIMService() *scim.Service {
	return scim.NewService(s.repo, scim.Dependencies{
		Capabilities:  s.capabilities,
		AuthSvc:       s.authSvc,
		SessionMgr:    s.sessionMgr,
		RBAC:          s.rbac,
		ConfigFunc:    s.scimConfig,
		AuditWithDiff: s.auditWithDiff,
	})
}

func (s *GatewayServer) scimService() *scim.Service {
	if s == nil {
		return nil
	}
	if s.scimSvc != nil && s.scimSvc.Store() == scim.Store(s.repo) {
		return s.scimSvc
	}
	return s.newSCIMService()
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	resp := map[string]any{
		"schemas": []string{scim.SchemaError},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if scimType != "" {
		resp["scimType"] = scimType
	}
	writeSCIMJSON(w, status, resp)
}

func writeSCIMServiceError(w http.ResponseWriter, r *http.Request, err *scim.Error) {
	if err == nil {
		return
	}
	if err.Internal != nil {
		logger.ErrorContext(r.Context(), "SCIM internal server error",
			slog.String("path", r.URL.Path),
			slog.String("error", logger.SanitizeError(err.Internal)),
		)
	}
	writeSCIMError(w, err.StatusCode, err.SCIMType, err.Detail)
}

func (s *GatewayServer) scimAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, scope, sErr := s.scimService().Authenticate(r.Context(), r)
		if sErr != nil {
			writeSCIMServiceError(w, r, sErr)
			return
		}
		ctx := auth.WithOperator(r.Context(), op)
		ctx = scim.WithScope(ctx, scope)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// --- SCIM Users HTTP Adapters ---

func (s *GatewayServer) handleSCIMListUsers(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	startIdx, count := scim.ParsePaginationQuery(r.URL.Query().Get("startIndex"), r.URL.Query().Get("count"))
	resp, sErr := s.scimService().ListUsers(r.Context(), orgID, r.URL.Query().Get("filter"), startIdx, count)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleSCIMCreateUser(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	var req scim.UserRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().CreateUser(r.Context(), orgID, req)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusCreated, res)
}

func (s *GatewayServer) handleSCIMGetUser(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	res, sErr := s.scimService().GetUser(r.Context(), orgID, userID)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMReplaceUser(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req scim.UserRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().ReplaceUser(r.Context(), orgID, userID, req)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMPatchUser(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	var patch scim.PatchRequest
	if err := decodeAdminJSON(w, r, &patch); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().PatchUser(r.Context(), orgID, userID, patch)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMDeleteUser(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if sErr := s.scimService().DeleteUser(r.Context(), orgID, userID); sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- SCIM Groups HTTP Adapters ---

func (s *GatewayServer) handleSCIMListGroups(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	startIdx, count := scim.ParsePaginationQuery(r.URL.Query().Get("startIndex"), r.URL.Query().Get("count"))
	resp, sErr := s.scimService().ListGroups(r.Context(), orgID, r.URL.Query().Get("filter"), startIdx, count)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleSCIMCreateGroup(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	var req scim.GroupRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().CreateGroup(r.Context(), orgID, req)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusCreated, res)
}

func (s *GatewayServer) handleSCIMGetGroup(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	teamID := strings.TrimSpace(chi.URLParam(r, "id"))
	res, sErr := s.scimService().GetGroup(r.Context(), orgID, teamID)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMReplaceGroup(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	teamID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req scim.GroupRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().ReplaceGroup(r.Context(), orgID, teamID, req)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMPatchGroup(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	teamID := strings.TrimSpace(chi.URLParam(r, "id"))
	var patch scim.PatchRequest
	if err := decodeAdminJSON(w, r, &patch); err != nil {
		writeSCIMError(w, http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, err.Error())
		return
	}
	res, sErr := s.scimService().PatchGroup(r.Context(), orgID, teamID, patch)
	if sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	writeSCIMJSON(w, http.StatusOK, res)
}

func (s *GatewayServer) handleSCIMDeleteGroup(w http.ResponseWriter, r *http.Request) {
	orgID := scim.OrgFromContext(r.Context())
	teamID := strings.TrimSpace(chi.URLParam(r, "id"))
	if sErr := s.scimService().DeleteGroup(r.Context(), orgID, teamID); sErr != nil {
		writeSCIMServiceError(w, r, sErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
