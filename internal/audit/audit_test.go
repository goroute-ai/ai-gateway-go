package audit_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/audit"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSIEMSink_DeliversSignedBatchAndAcksOutbox(t *testing.T) {
	ctx := t.Context()
	secret := "siem-test-hmac-secret"

	var gotSig string
	var gotBody []byte
	var gotBatchID string
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotSig = r.Header.Get("X-GoRoute-Signature-256")
		gotBatchID = r.Header.Get("X-GoRoute-Batch-ID")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	require.NoError(t, err)

	repo := storage.NewMemoryRepository()
	sink := audit.NewSIEMSink(audit.SIEMSinkConfig{
		URL:           srv.URL,
		Secret:        secret,
		BatchSize:     10,
		FlushInterval: time.Hour,
		Timeout:       2 * time.Second,
		MaxQueueSize:  100,
	}, pol, repo)
	require.NotNil(t, sink)
	t.Cleanup(func() { _ = sink.Close(ctx) })

	require.NoError(t, sink.Enqueue(&domain.AuditLog{
		ID:      "aud-hmac-1",
		OrgID:   "org-1",
		Action:  "key.created",
		Details: map[string]any{"api_key": "sk-secret-must-redact"},
	}))
	require.NoError(t, sink.Flush(ctx))

	assert.Equal(t, int32(1), calls.Load())
	assert.NotEmpty(t, gotBatchID)
	assert.NotContains(t, string(gotBody), "sk-secret-must-redact")

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBody)
	assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), gotSig)

	delivered, failed, dropped := sink.Stats()
	assert.Equal(t, int64(1), delivered)
	assert.Equal(t, int64(0), failed)
	assert.Equal(t, int64(0), dropped)

	pending, dead, err := sink.OutboxStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(0), pending)
	assert.Equal(t, int64(0), dead)
}

func TestPruneLedgerOnce_DeletesExpiredRows(t *testing.T) {
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	now := time.Now().UTC()

	require.NoError(t, repo.RecordAuditLog(ctx, &domain.AuditLog{
		ID:        "aud-old",
		OrgID:     "org-ret",
		Action:    "old.event",
		CreatedAt: now.AddDate(0, 0, -40),
	}))
	require.NoError(t, repo.RecordAuditLog(ctx, &domain.AuditLog{
		ID:        "aud-fresh",
		OrgID:     "org-ret",
		Action:    "fresh.event",
		CreatedAt: now.Add(-time.Hour),
	}))

	audit.PruneLedgerOnce(ctx, repo, 30, 30, now)

	logs, err := repo.ListAuditLogs(ctx, "org-ret", 10)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	assert.Equal(t, "aud-fresh", logs[0].ID)
}

func TestKeyRotationSinks_RejectInsecureHTTP(t *testing.T) {
	pol, err := network.NewPolicy(config.OutboundSSRFConfig{})
	require.NoError(t, err)

	_, err = audit.NewKeyRotationSecretSink(config.AuthConfig{
		KeyRotationSink: config.KeyRotationSinkConfig{
			Driver:  "webhook",
			Address: "http://insecure.example.com/hook",
			Token:   "tok-1",
		},
	}, pol)
	require.Error(t, err)

	_, err = audit.NewKeyRotationDelivery(config.AuthConfig{
		KeyRotationDeliveryURL:   "http://insecure.example.com/rotate",
		KeyRotationDeliveryToken: "tok-1",
	}, pol)
	require.Error(t, err)
}
