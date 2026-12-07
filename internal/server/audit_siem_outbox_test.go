package server

import (
	"context"
	"errors"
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
)

func auditSIEMTestPolicy(t *testing.T) *network.Policy {
	t.Helper()
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowLoopbackHTTP:    true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func auditSIEMTestConfig(url string) AuditSIEMSinkConfig {
	return AuditSIEMSinkConfig{
		URL: url, BatchSize: 10, FlushInterval: time.Hour,
		Timeout: 100 * time.Millisecond, MaxQueueSize: 100,
	}
}

func TestAuditSIEMOverflowSurfacesRecordAuditLogErrorAndRetainsLocal(t *testing.T) {
	repo := storage.NewMemoryRepository()
	sink := audit.NewPassiveSIEMSink(repo, 1)
	repo.SetAuditLogObserver(sink.Enqueue)
	if err := repo.RecordAuditLog(t.Context(), &domain.AuditLog{ID: "accepted", OrgID: "org", Action: "key.created"}); err != nil {
		t.Fatalf("first RecordAuditLog: %v", err)
	}
	if err := repo.RecordAuditLog(t.Context(), &domain.AuditLog{ID: "capacity", OrgID: "org", Action: "key.revoked"}); !errors.Is(err, storage.ErrAuditSIEMOutboxCapacity) {
		t.Fatalf("second RecordAuditLog error = %v, want capacity", err)
	}
	logs, err := repo.ListAuditLogs(t.Context(), "org", 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("authoritative local logs=%d err=%v, want 2", len(logs), err)
	}
	pending, dead, err := repo.GetAuditSIEMOutboxDepths(t.Context())
	if err != nil || pending != 1 || dead != 0 {
		t.Fatalf("pending=%d dead=%d err=%v", pending, dead, err)
	}
	_, _, dropped := sink.Stats()
	if dropped != 1 {
		t.Fatalf("enqueue rejections=%d, want 1", dropped)
	}
}

func TestAuditSIEMNon2xxRetryUsesStableBatchIdentity(t *testing.T) {
	var calls atomic.Int32
	var batchIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchIDs = append(batchIDs, r.Header.Get("X-Gateway-Idempotency-Key"))
		if calls.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	repo := storage.NewMemoryRepository()
	if err := repo.EnqueueAuditSIEMOutboxEvent(t.Context(), &domain.AuditLog{ID: "retry", Action: "key.created"}, 10); err != nil {
		t.Fatal(err)
	}
	sink := NewAuditSIEMSink(auditSIEMTestConfig(server.URL), auditSIEMTestPolicy(t), repo)
	defer sink.Close(context.Background())
	if err := sink.Flush(t.Context()); err == nil {
		t.Fatal("first non-2xx delivery must fail")
	}
	pending, dead, err := sink.OutboxStats(t.Context())
	if err != nil || pending != 1 || dead != 0 {
		t.Fatalf("pending=%d dead=%d err=%v", pending, dead, err)
	}
	time.Sleep(220 * time.Millisecond)
	if err := sink.Flush(t.Context()); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	if len(batchIDs) != 2 || batchIDs[0] == "" || batchIDs[0] != batchIDs[1] {
		t.Fatalf("batch idempotency keys = %v", batchIDs)
	}
	delivered, _, _ := sink.Stats()
	if delivered != 1 {
		t.Fatalf("delivered=%d, want 1", delivered)
	}
}

func TestAuditSIEMRetryExhaustionDeadLettersWithoutDeleting(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "terminal", http.StatusInternalServerError)
	}))
	defer server.Close()
	repo := storage.NewMemoryRepository()
	if err := repo.EnqueueAuditSIEMOutboxEvent(t.Context(), &domain.AuditLog{ID: "dead", Action: "key.created"}, 10); err != nil {
		t.Fatal(err)
	}
	sink := NewAuditSIEMSink(auditSIEMTestConfig(server.URL), auditSIEMTestPolicy(t), repo)
	sink.SetMaxAttempts(2)
	defer sink.Close(context.Background())
	if err := sink.Flush(t.Context()); err == nil {
		t.Fatal("first attempt must fail")
	}
	time.Sleep(220 * time.Millisecond)
	if err := sink.Flush(t.Context()); err == nil {
		t.Fatal("second attempt must fail")
	}
	pending, dead, err := sink.OutboxStats(t.Context())
	if err != nil || pending != 0 || dead != 1 {
		t.Fatalf("pending=%d dead=%d err=%v, want retained dead letter", pending, dead, err)
	}
}

func TestAuditSIEMShutdownFailurePreservesBacklogForRestart(t *testing.T) {
	var healthy atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	repo := storage.NewMemoryRepository()
	if err := repo.EnqueueAuditSIEMOutboxEvent(t.Context(), &domain.AuditLog{ID: "shutdown", Action: "key.created"}, 10); err != nil {
		t.Fatal(err)
	}
	first := NewAuditSIEMSink(auditSIEMTestConfig(server.URL), auditSIEMTestPolicy(t), repo)
	if err := first.Close(t.Context()); err == nil {
		t.Fatal("shutdown with failed final delivery must return an error")
	}
	pending, _, err := repo.GetAuditSIEMOutboxDepths(t.Context())
	if err != nil || pending != 1 {
		t.Fatalf("pending after shutdown=%d err=%v", pending, err)
	}
	healthy.Store(true)
	second := NewAuditSIEMSink(auditSIEMTestConfig(server.URL), auditSIEMTestPolicy(t), repo)
	defer second.Close(context.Background())
	time.Sleep(220 * time.Millisecond)
	if err := second.Flush(t.Context()); err != nil {
		t.Fatalf("restart flush: %v", err)
	}
	pending, dead, err := second.OutboxStats(t.Context())
	if err != nil || pending != 0 || dead != 0 {
		t.Fatalf("after restart pending=%d dead=%d err=%v", pending, dead, err)
	}
}

func TestAuditSIEMTimeoutRemainsDurableAndRetries(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(100 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	repo := storage.NewMemoryRepository()
	if err := repo.EnqueueAuditSIEMOutboxEvent(t.Context(), &domain.AuditLog{ID: "timeout", Action: "key.created"}, 10); err != nil {
		t.Fatal(err)
	}
	cfg := auditSIEMTestConfig(server.URL)
	cfg.Timeout = 10 * time.Millisecond
	sink := NewAuditSIEMSink(cfg, auditSIEMTestPolicy(t), repo)
	defer sink.Close(context.Background())
	if err := sink.Flush(t.Context()); err == nil {
		t.Fatal("timeout must fail")
	}
	pending, _, err := sink.OutboxStats(t.Context())
	if err != nil || pending != 1 {
		t.Fatalf("pending after timeout=%d err=%v", pending, err)
	}
	time.Sleep(220 * time.Millisecond)
	if err := sink.Flush(t.Context()); err != nil {
		t.Fatalf("timeout retry: %v", err)
	}
	pending, _, err = sink.OutboxStats(t.Context())
	if err != nil || pending != 0 {
		t.Fatalf("pending after timeout retry=%d err=%v", pending, err)
	}
}
