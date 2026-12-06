package server

import (
	"context"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/audit"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// AuditSIEMSinkConfig configures durable batched audit log export to an external SIEM webhook.
type AuditSIEMSinkConfig = audit.SIEMSinkConfig

// AuditSIEMSink delivers a durable, sanitized, asynchronous copy of administrative audit records.
type AuditSIEMSink = audit.SIEMSink

// NewAuditSIEMSink creates and starts a durable SIEM webhook sink.
func NewAuditSIEMSink(cfg AuditSIEMSinkConfig, netPolicy *network.Policy, repos ...storage.Repository) *AuditSIEMSink {
	if len(repos) > 0 {
		return audit.NewSIEMSink(cfg, netPolicy, repos[0])
	}
	return audit.NewSIEMSink(cfg, netPolicy)
}

func logAuditPersistenceError(ctx context.Context, err error) {
	audit.LogPersistenceError(ctx, err)
}

func (s *GatewayServer) startLedgerRetentionPruner(ctx context.Context) {
	if s == nil || s.repo == nil || s.cfg == nil {
		return
	}
	audit.StartLedgerRetentionPruner(ctx, s.capabilities().LedgerRetention, s.cfg.FinOps.SpendLogRetentionDays, s.cfg.Audit.RetentionDays)
}

func newKeyRotationDelivery(cfg config.AuthConfig, policy *network.Policy) (auth.RotationDelivery, error) {
	return audit.NewKeyRotationDelivery(cfg, policy)
}

func newKeyRotationSecretSink(cfg config.AuthConfig, policy *network.Policy) (auth.KeySecretSink, error) {
	return audit.NewKeyRotationSecretSink(cfg, policy)
}

func newKeyRotationSecretSinkWithClient(cfg config.AuthConfig, client *http.Client, policy *network.Policy) (auth.KeySecretSink, error) {
	return audit.NewKeyRotationSecretSinkWithClient(cfg, client, policy)
}
