package a2a

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestSanitizeOutboxTargetURLStripsCredentialsAndQuery(t *testing.T) {
	sanitized := sanitizeOutboxTargetURL("https://alice:supersecret@example.com/cb?token=xyz#frag")
	for _, secret := range []string{"alice", "supersecret", "token=xyz", "frag"} {
		if strings.Contains(sanitized, secret) {
			t.Fatalf("sanitized URL %q leaks %q", sanitized, secret)
		}
	}
	if !strings.Contains(sanitized, "example.com") {
		t.Fatalf("sanitized URL %q lost the host", sanitized)
	}
}

func TestOutboxDeadLetterLogRedactsLegacyUserinfo(t *testing.T) {
	var buf bytes.Buffer
	previous := logger.L()
	logger.SetGlobal(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { logger.SetGlobal(previous) })

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer target.Close()

	parsed, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.User = url.UserPassword("alice", "supersecret")
	legacyURL := parsed.String() + "/cb?token=xyz"

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	repo := storage.NewMemoryRepository()
	event := &domain.A2AOutboxEvent{
		ID:            "legacy_outbox_event",
		TaskID:        "task_legacy",
		EventType:     "status",
		TargetURL:     legacyURL,
		PayloadJSON:   `{"state":"working"}`,
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: time.Now().UTC().Add(-time.Second),
		CreatedAt:     time.Now().UTC(),
	}
	if err := repo.CreateA2AOutboxEvent(context.Background(), event); err != nil {
		t.Fatal(err)
	}

	worker := NewOutboxWorker(repo, policy, 1, time.Millisecond)
	if err := worker.ProcessPendingEvents(context.Background()); err != nil {
		t.Fatalf("ProcessPendingEvents: %v", err)
	}
	stored, err := repo.GetA2AOutboxEvent(context.Background(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != domain.OutboxStatusDeadLetter {
		t.Fatalf("status = %s, want dead_letter", stored.Status)
	}

	logs := buf.String()
	for _, secret := range []string{"alice", "supersecret", "token=xyz"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("outbox logs leak %q:\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, "dead-lettered") {
		t.Fatalf("expected dead-letter log, got:\n%s", logs)
	}
}
