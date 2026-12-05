package observability

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

// buildResource constructs a standards-compliant OpenTelemetry Resource containing
// telemetry.sdk.*, OTEL_RESOURCE_ATTRIBUTES, host/container/OS/runtime metadata,
// service.name, service.version, deployment.environment.name, and service.instance.id.
//
// Process owner detection (resource.WithProcessOwner) is intentionally omitted so
// minimal distroless containers (UID 65532 without /etc/passwd) never fail startup.
func buildResource(ctx context.Context, cfg config.OTelConfig, opts RuntimeOptions) (*resource.Resource, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	detected, err := resource.New(ctx,
		resource.WithFromEnv(),
		resource.WithHost(),
		resource.WithContainer(),
		resource.WithOS(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
		resource.WithProcessRuntimeDescription(),
	)
	if err != nil {
		if !errors.Is(err, resource.ErrPartialResource) && !errors.Is(err, resource.ErrSchemaURLConflict) {
			return nil, err
		}
		slog.WarnContext(WithSkipOTLPLog(ctx), "Partial OpenTelemetry resource detected; continuing with available attributes",
			slog.String("component", "observability"),
			slog.String("error", redaction.Error(err)),
		)
	}

	base, mergeErr := resource.Merge(resource.Default(), detected)
	if mergeErr != nil {
		if !errors.Is(mergeErr, resource.ErrSchemaURLConflict) && !errors.Is(mergeErr, resource.ErrPartialResource) {
			return nil, mergeErr
		}
		if base == nil {
			base = resource.Default()
		}
	}

	explicitAttrs := buildExplicitResourceAttrs(cfg, opts, base)
	merged, err := resource.Merge(base, resource.NewSchemaless(explicitAttrs...))
	if err != nil {
		if !errors.Is(err, resource.ErrSchemaURLConflict) && !errors.Is(err, resource.ErrPartialResource) {
			return nil, err
		}
		if merged == nil {
			return base, nil
		}
	}
	return merged, nil
}

func buildExplicitResourceAttrs(cfg config.OTelConfig, opts RuntimeOptions, base *resource.Resource) []attribute.KeyValue {
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = "ai-gateway-go"
	}
	attrs := []attribute.KeyValue{
		attribute.String("service.name", serviceName),
	}

	version := strings.TrimSpace(opts.ServiceVersion)
	if version == "" {
		version = strings.TrimSpace(cfg.ServiceVersion)
	}
	if version != "" {
		attrs = append(attrs, attribute.String("service.version", version))
	}

	if env := strings.TrimSpace(cfg.DeploymentEnvironment); env != "" {
		attrs = append(attrs, attribute.String("deployment.environment.name", env))
	}

	if !hasResourceAttr(base, "service.instance.id") {
		attrs = append(attrs, attribute.String("service.instance.id", resolveServiceInstanceID()))
	}
	return attrs
}

func hasResourceAttr(res *resource.Resource, key attribute.Key) bool {
	if res == nil {
		return false
	}
	val, ok := res.Set().Value(key)
	return ok && strings.TrimSpace(val.AsString()) != ""
}

func resolveServiceInstanceID() string {
	for _, envKey := range []string{"POD_NAME", "HOSTNAME"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return uuid.NewString()
}
