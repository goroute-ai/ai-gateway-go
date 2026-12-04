package a2a

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// AdmissionRequest describes a logical A2A operation requiring transport-neutral
// authentication, endpoint and agent authorization, external policy evaluation,
// and optional quota reservation.
type AdmissionRequest struct {
	Operation         string
	HTTPMethod        string
	LogicalPath       string
	AgentSlug         string
	ResourceID        string
	EstimatedChars    int
	CheckEndpointRBAC bool
	CheckAgentRBAC    bool
	AcquireQuota      bool
	Headers           http.Header
	RequestID         string
}

// AdmissionLease holds the admitted caller identity and release/settlement
// callbacks for any acquired rate-limit or budget lease. Settle records the actual
// observed cost; Release settles with zero cost when no explicit settlement ran.
type AdmissionLease struct {
	Identity *domain.IdentityContext
	Release  func()
	Settle   func(costMicros int64)
}

// ProtocolAdmitter enforces transport-neutral Data Plane admission shared between
// HTTP and gRPC A2A handlers.
type ProtocolAdmitter interface {
	AuthenticateA2A(ctx context.Context, headers http.Header, method string) (*domain.IdentityContext, error)
	AuthorizeAndAcquireA2A(ctx context.Context, idCtx *domain.IdentityContext, req AdmissionRequest) (*AdmissionLease, error)
}

// MetadataToHTTPHeaders converts incoming gRPC metadata into canonical HTTP headers
// so transport-neutral authenticators, delegation narrowing, and client-app policies
// evaluate gRPC calls identically to HTTP requests.
func MetadataToHTTPHeaders(ctx context.Context) http.Header {
	headers := make(http.Header)
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return headers
	}
	for key, vals := range md {
		if strings.HasPrefix(key, ":") || strings.HasSuffix(key, "-bin") {
			continue
		}
		for _, v := range vals {
			headers.Add(key, v)
		}
	}
	return headers
}

// MapErrorToGRPC translates domain.GatewayError and A2AError values into appropriate gRPC status errors.
func MapErrorToGRPC(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
		return status.Error(httpStatusToGRPCCode(gwErr.StatusCode), gwErr.Message)
	}
	if a2aErr, ok := errors.AsType[*A2AError](err); ok {
		switch a2aErr.Code {
		case CodeTaskNotFound:
			return status.Error(codes.NotFound, a2aErr.Message)
		case CodeAgentKilled:
			return status.Error(codes.Unavailable, a2aErr.Message)
		case CodeBudgetExceeded:
			return status.Error(codes.ResourceExhausted, a2aErr.Message)
		case CodeTaskAlreadyCompleted:
			return status.Error(codes.FailedPrecondition, a2aErr.Message)
		case CodeInvalidTaskPayload, CodeTaskStateTransitionInvalid:
			return status.Error(codes.InvalidArgument, a2aErr.Message)
		default:
			return status.Error(codes.InvalidArgument, a2aErr.Message)
		}
	}
	return status.Error(codes.Internal, err.Error())
}

func httpStatusToGRPCCode(httpStatus int) codes.Code {
	switch httpStatus {
	case http.StatusBadRequest:
		return codes.InvalidArgument
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound:
		return codes.NotFound
	case http.StatusConflict:
		return codes.FailedPrecondition
	case http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case http.StatusNotImplemented:
		return codes.Unimplemented
	case http.StatusServiceUnavailable:
		return codes.Unavailable
	default:
		return codes.Internal
	}
}
