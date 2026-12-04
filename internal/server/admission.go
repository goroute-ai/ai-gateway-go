package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const errCodeUnauthenticated = "unauthenticated"

// ProtocolAdmission provides transport-neutral Data Plane admission shared by
// HTTP and native gRPC protocol endpoints.
type ProtocolAdmission struct {
	srv *GatewayServer
}

// ProtocolAdmission returns the server's transport-neutral protocol admission service.
func (s *GatewayServer) ProtocolAdmission() *ProtocolAdmission {
	return &ProtocolAdmission{srv: s}
}

// AuthenticateA2A authenticates a transport-neutral A2A request using the exact same
// Data Plane identity, access-rule enrichment, read-only method, delegation narrowing,
// and client-app policies enforced by HTTP DataPlaneMiddleware.
func (p *ProtocolAdmission) AuthenticateA2A(ctx context.Context, headers http.Header, method string) (*domain.IdentityContext, error) {
	if p == nil || p.srv == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "server_not_initialized",
			Message:    "Gateway server is not initialized",
		}
	}
	if p.srv.cfg != nil && !p.srv.cfg.A2A.Enabled {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "a2a_disabled",
			Message:    "A2A protocol is disabled by gateway configuration",
		}
	}
	if method == "" {
		method = http.MethodPost
	}
	syntheticReq := &http.Request{
		Method: method,
		URL:    &url.URL{Path: "/a2a/v1/agents"},
		Header: headers.Clone(),
	}
	if syntheticReq.Header == nil {
		syntheticReq.Header = make(http.Header)
	}
	return auth.AuthenticateDataPlaneRequest(ctx, p.srv.authSvc, p.srv.rbac, syntheticReq, false)
}

// AuthorizeAndAcquireA2A enforces A2A enablement, endpoint allowlist, agent RBAC,
// external CustomAuthorizer evaluation, and optional rate-limit/quota admission.
func (p *ProtocolAdmission) AuthorizeAndAcquireA2A(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req a2a.AdmissionRequest,
) (*a2a.AdmissionLease, error) {
	if p == nil || p.srv == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "server_not_initialized",
			Message:    "Gateway server is not initialized",
		}
	}
	if p.srv.cfg != nil && !p.srv.cfg.A2A.Enabled {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "a2a_disabled",
			Message:    "A2A protocol is disabled by gateway configuration",
		}
	}
	if idCtx == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       errCodeUnauthenticated,
			Message:    "Identity context required for A2A communication",
		}
	}
	if err := p.authorizeRBAC(idCtx, req); err != nil {
		return nil, err
	}
	if p.srv.customAuthorizer != nil {
		resourceID := req.ResourceID
		if resourceID == "" {
			resourceID = req.AgentSlug
		}
		if err := p.srv.evaluateCustomAuthorizer(ctx, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionA2AInvoke,
			ResourceType: "a2a_agent",
			ResourceID:   resourceID,
			A2AAgent:     req.AgentSlug,
			HTTPMethod:   req.HTTPMethod,
			HTTPPath:     req.LogicalPath,
		}); err != nil {
			return nil, err
		}
	}
	release := func() {}
	settle := func(int64) {}
	if req.AcquireQuota && p.srv.limiter != nil {
		qSettle, _, _, err := p.acquireQuotaInternal(ctx, idCtx, req, nil, "", nil, nil)
		if err != nil {
			return nil, err
		}
		settle = qSettle
		release = func() { qSettle(0) }
	}
	return &a2a.AdmissionLease{
		Identity: idCtx,
		Release:  release,
		Settle:   settle,
	}, nil
}

func (p *ProtocolAdmission) authorizeRBAC(idCtx *domain.IdentityContext, req a2a.AdmissionRequest) error {
	if p.srv.rbac == nil {
		return nil
	}
	if req.CheckEndpointRBAC && req.LogicalPath != "" {
		if err := p.srv.rbac.AuthorizeEndpoint(idCtx, req.LogicalPath); err != nil {
			return err
		}
	}
	if req.CheckAgentRBAC && req.AgentSlug != "" {
		if err := p.srv.rbac.AuthorizeA2AAgent(idCtx, req.AgentSlug); err != nil {
			return err
		}
	}
	return nil
}

func (p *ProtocolAdmission) acquireQuotaInternal(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req a2a.AdmissionRequest,
	httpReq *http.Request,
	endUser string,
	metadata map[string]string,
	ext *domain.GoRouteExtensions,
) (func(costMicros int64), *domain.RateLimitHeaderMetadata, bool, error) {
	if p == nil || p.srv == nil || p.srv.limiter == nil || idCtx == nil {
		return func(int64) {}, nil, false, nil
	}
	model := "a2a/" + req.AgentSlug
	if httpReq == nil {
		httpReq = &http.Request{
			Method: req.HTTPMethod,
			URL:    &url.URL{Path: req.LogicalPath},
			Header: req.Headers.Clone(),
		}
		if httpReq.Header == nil {
			httpReq.Header = make(http.Header)
		}
	}
	qCtx, _, qStateErr := withRequestQuotaState(ctx, httpReq, idCtx, endUser, metadata, ext)
	if qStateErr != nil {
		return nil, nil, false, qStateErr
	}
	estTokens := max(1, req.EstimatedChars/4)
	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		reqID = "grpc-" + uuid.NewString()
	}
	handle, rlMeta, throttled, qErr := p.srv.acquireQuotaWithThrottleUsingEstimator(
		qCtx,
		idCtx,
		model,
		estTokens,
		0,
		reqID,
		func(context.Context, string) (int64, bool, error) { return 0, false, nil },
	)
	if qErr != nil {
		p.srv.collector.Record(admissionFailureObservation(qErr))
		return nil, nil, false, qErr
	}
	return func(costMicros int64) { handle.Reconcile(estTokens, 0, costMicros) }, rlMeta, throttled, nil
}
