package admission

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
	svc *Service
}

// ProtocolAdmission returns a transport-neutral ProtocolAdmission facade backed by s.
func (s *Service) ProtocolAdmission() *ProtocolAdmission {
	return &ProtocolAdmission{svc: s}
}

// AuthenticateA2A authenticates a transport-neutral A2A request using the exact
// same Data Plane identity, access-rule enrichment, read-only method,
// delegation narrowing, and client-app policies enforced by HTTP DataPlaneMiddleware.
func (p *ProtocolAdmission) AuthenticateA2A(ctx context.Context, headers http.Header, method string) (*domain.IdentityContext, error) {
	if p == nil || p.svc == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "server_not_initialized",
			Message:    "Gateway server is not initialized",
		}
	}
	if !p.svc.config().A2AEnabled {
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
	return auth.AuthenticateDataPlaneRequest(ctx, p.svc.deps.AuthSvc, p.svc.deps.RBAC, syntheticReq, false)
}

// AuthorizeAndAcquireA2A enforces A2A enablement, endpoint allowlist, agent
// RBAC, external CustomAuthorizer evaluation, and optional rate-limit/quota admission.
func (p *ProtocolAdmission) AuthorizeAndAcquireA2A(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req a2a.AdmissionRequest,
) (*a2a.AdmissionLease, error) {
	if err := p.validateA2APreconditions(idCtx); err != nil {
		return nil, err
	}
	if err := p.authorizeRBAC(idCtx, req); err != nil {
		return nil, err
	}
	if err := p.evaluateCustomAuthz(ctx, idCtx, req); err != nil {
		return nil, err
	}
	release := func() {}
	settle := func(int64) {}
	if req.AcquireQuota && p.svc.deps.Limiter != nil {
		qSettle, _, _, err := p.AcquireQuotaForHTTP(ctx, idCtx, req, nil, "", nil, nil)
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

func (p *ProtocolAdmission) validateA2APreconditions(idCtx *domain.IdentityContext) error {
	if p == nil || p.svc == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "server_not_initialized",
			Message:    "Gateway server is not initialized",
		}
	}
	if !p.svc.config().A2AEnabled {
		return &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "a2a_disabled",
			Message:    "A2A protocol is disabled by gateway configuration",
		}
	}
	if idCtx == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       errCodeUnauthenticated,
			Message:    "Identity context required for A2A communication",
		}
	}
	return nil
}

func (p *ProtocolAdmission) evaluateCustomAuthz(ctx context.Context, idCtx *domain.IdentityContext, req a2a.AdmissionRequest) error {
	if p.svc.deps.HasCustomAuthorizer == nil || !p.svc.deps.HasCustomAuthorizer() || p.svc.deps.EvaluateCustomAuthorizer == nil {
		return nil
	}
	resourceID := req.ResourceID
	if resourceID == "" {
		resourceID = req.AgentSlug
	}
	return p.svc.deps.EvaluateCustomAuthorizer(ctx, &auth.AuthzRequest{
		Identity:     idCtx,
		Action:       auth.AuthzActionA2AInvoke,
		ResourceType: "a2a_agent",
		ResourceID:   resourceID,
		A2AAgent:     req.AgentSlug,
		HTTPMethod:   req.HTTPMethod,
		HTTPPath:     req.LogicalPath,
	})
}

func (p *ProtocolAdmission) authorizeRBAC(idCtx *domain.IdentityContext, req a2a.AdmissionRequest) error {
	if p.svc.deps.RBAC == nil {
		return nil
	}
	if req.CheckEndpointRBAC && req.LogicalPath != "" {
		if err := p.svc.deps.RBAC.AuthorizeEndpoint(idCtx, req.LogicalPath); err != nil {
			return err
		}
	}
	if req.CheckAgentRBAC && req.AgentSlug != "" {
		if err := p.svc.deps.RBAC.AuthorizeA2AAgent(idCtx, req.AgentSlug); err != nil {
			return err
		}
	}
	return nil
}

// AcquireQuotaForHTTP acquires A2A quotas using optional HTTP request context
// attributes and records admission failures on the observability collector.
func (p *ProtocolAdmission) AcquireQuotaForHTTP(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req a2a.AdmissionRequest,
	httpReq *http.Request,
	endUser string,
	metadata map[string]string,
	ext *domain.GoRouteExtensions,
) (func(costMicros int64), *domain.RateLimitHeaderMetadata, bool, error) {
	if p == nil || p.svc == nil || p.svc.deps.Limiter == nil || idCtx == nil {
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
	qCtx, _, qStateErr := WithRequestQuotaState(ctx, httpReq, idCtx, endUser, metadata, ext)
	if qStateErr != nil {
		return nil, nil, false, qStateErr
	}
	estTokens := max(1, req.EstimatedChars/4)
	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		reqID = "grpc-" + uuid.NewString()
	}
	handle, rlMeta, throttled, qErr := p.svc.AcquireQuotaWithThrottleUsingEstimator(
		qCtx,
		idCtx,
		model,
		estTokens,
		0,
		reqID,
		func(context.Context, string) (int64, bool, error) { return 0, false, nil },
	)
	if qErr != nil {
		if p.svc.deps.Collector != nil {
			p.svc.deps.Collector.Record(FailureObservation(qErr))
		}
		return nil, nil, false, qErr
	}
	return func(costMicros int64) { handle.Reconcile(estTokens, 0, costMicros) }, rlMeta, throttled, nil
}
