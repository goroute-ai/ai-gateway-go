package server_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

// capabilityLimitedRepo deliberately hides optional extension interfaces that
// *storage.MemoryRepository otherwise promotes.
type capabilityLimitedRepo struct {
	storage.Repository
}

func TestServerNewFailsFastWhenQuotaRecoveryRequiresMissingCapability(t *testing.T) {
	cfg := config.Default()
	cfg.RateLimit.Enabled = true
	cfg.RateLimit.QuotaRecoveryMode = "all"

	_, err := server.New(cfg, &capabilityLimitedRepo{Repository: storage.NewMemoryRepository()}, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "storage.QuotaRecoveryRepository")
}

func TestServerNewAcceptsQuotaRecoveryWithMemoryRepository(t *testing.T) {
	cfg := config.Default()
	cfg.RateLimit.Enabled = true
	cfg.RateLimit.QuotaRecoveryMode = "all"

	srv, err := server.New(cfg, storage.NewMemoryRepository(), nil, nil)
	require.NoError(t, err)
	require.NotNil(t, srv)
}

func TestServerNewFailsFastWhenSIEMExportCannotBoundOutbox(t *testing.T) {
	cfg := config.Default()
	cfg.Audit.SIEMWebhook.Enabled = true
	cfg.Audit.SIEMWebhook.URL = "https://siem.example.invalid/ingest"

	_, err := server.New(cfg, &capabilityLimitedRepo{Repository: storage.NewMemoryRepository()}, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "storage.AuditSIEMOutboxConfigurer")
}
