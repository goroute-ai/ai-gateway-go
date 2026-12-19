package a2a

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// OutboxWorker processes asynchronous webhook push notifications via the Transactional Outbox pattern.
type OutboxWorker struct {
	repo       OutboxStore
	vault      *auth.Vault
	httpClient *http.Client
	maxRetries int
	interval   time.Duration
	stopCh     chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup
}

// SetVault attaches the Vault used to decrypt push notification auth tokens at delivery time.
func (w *OutboxWorker) SetVault(v *auth.Vault) {
	if w != nil {
		w.vault = v
	}
}

// NewOutboxWorker constructs a new OutboxWorker instance.
func NewOutboxWorker(
	repo OutboxStore,
	netPolicy *network.Policy,
	maxRetries int,
	interval time.Duration,
) *OutboxWorker {
	if maxRetries <= 0 {
		maxRetries = 5
	}
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}

	client := network.NewNoRedirectHTTPClient(netPolicy)
	client.Timeout = 10 * time.Second

	return &OutboxWorker{
		repo:       repo,
		httpClient: client,
		maxRetries: maxRetries,
		interval:   interval,
		stopCh:     make(chan struct{}),
	}
}

// Start launches the outbox drain background daemon.
func (w *OutboxWorker) Start(ctx context.Context) {
	if w == nil {
		return
	}
	w.wg.Add(1)
	go w.run(ctx)
}

// Stop cleanly halts the background daemon.
func (w *OutboxWorker) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.stopCh)
	})
	w.wg.Wait()
}

func (w *OutboxWorker) run(ctx context.Context) {
	defer w.wg.Done()
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.stopCh:
			return
		case <-ticker.C:
			if err := w.ProcessPendingEvents(ctx); err != nil {
				logger.WarnContext(ctx, "A2A outbox processing failed", slog.Any("error", err))
			}
		}
	}
}

// ProcessPendingEvents synchronously drains pending outbox events and returns persistence failures.
func (w *OutboxWorker) ProcessPendingEvents(ctx context.Context) error {
	events, err := w.repo.ClaimPendingA2AOutboxEvents(ctx, 50)
	if err != nil {
		return fmt.Errorf("claim A2A outbox events: %w", err)
	}
	var transitionErrors []error
	for _, ev := range events {
		if w.deliverEvent(ctx, ev) {
			ev.Status = domain.OutboxStatusSent
			if err := w.repo.UpdateA2AOutboxEvent(ctx, ev); err != nil {
				transitionErrors = append(transitionErrors, fmt.Errorf("mark A2A event %s sent: %w", ev.ID, err))
			}
			continue
		}
		if ev.AttemptCount >= w.maxRetries {
			logger.WarnContext(ctx, "outbox webhook dead-lettered after max retries",
				slog.String("event_id", ev.ID), slog.String("task_id", ev.TaskID),
				slog.String("target_url", sanitizeOutboxTargetURL(ev.TargetURL)), slog.Int("attempts", ev.AttemptCount),
			)
			ev.Status = domain.OutboxStatusDeadLetter
		} else {
			// Claim has already incremented AttemptCount: the first retry waits 100ms.
			exponent := min(max(ev.AttemptCount-1, 0), 20)
			ev.NextAttemptAt = time.Now().UTC().Add((time.Duration(1) << exponent) * 100 * time.Millisecond)
			ev.Status = domain.OutboxStatusPending
			logger.WarnContext(ctx, "outbox webhook delivery failed; retry scheduled",
				slog.String("event_id", ev.ID), slog.String("task_id", ev.TaskID),
				slog.String("target_url", sanitizeOutboxTargetURL(ev.TargetURL)),
				slog.Int("attempts", ev.AttemptCount),
				slog.Time("next_attempt_at", ev.NextAttemptAt),
			)
		}
		if err := w.repo.UpdateA2AOutboxEvent(ctx, ev); err != nil {
			transitionErrors = append(transitionErrors, fmt.Errorf("persist A2A event %s transition: %w", ev.ID, err))
		}
	}
	return errors.Join(transitionErrors...)
}

// sanitizeOutboxTargetURL strips embedded credentials, query parameters, and
// fragments so legacy outbox rows never leak secrets into logs or SIEM.
func sanitizeOutboxTargetURL(raw string) string {
	return logger.SanitizeURLForLog(raw)
}

func (w *OutboxWorker) deliverEvent(ctx context.Context, ev *domain.A2AOutboxEvent) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ev.TargetURL, bytes.NewReader([]byte(ev.PayloadJSON)))
	if err != nil {
		return false
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway-Event-Id", ev.ID)
	req.Header.Set("X-Gateway-Task-Id", ev.TaskID)
	attempt := max(ev.AttemptCount, 1)
	req.Header.Set("X-Gateway-Delivery-Attempt", fmt.Sprintf("%d", attempt))
	req.Header.Set("Idempotency-Key", ev.ID)

	if w.repo != nil && ev.TaskID != "" {
		pushCfg, cfgErr := w.repo.GetA2APushNotificationConfig(ctx, ev.TaskID)
		if cfgErr != nil && !errors.Is(cfgErr, storage.ErrNotFound) {
			logger.WarnContext(ctx, "outbox webhook push config lookup failed; failing delivery closed",
				slog.String("event_id", ev.ID),
				slog.String("task_id", ev.TaskID),
				slog.String("error", cfgErr.Error()),
			)
			return false
		}
		if pushCfg != nil && pushCfg.AuthToken != "" {
			if authErr := ApplyPushAuthWithAAD(w.vault, ev.TaskID, pushCfg.AuthToken, req); authErr != nil {
				logger.WarnContext(ctx, "outbox webhook push auth decryption failed; failing delivery closed",
					slog.String("event_id", ev.ID),
					slog.String("task_id", ev.TaskID),
					slog.String("error", authErr.Error()),
				)
				return false
			}
		}
	}

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	return resp.StatusCode >= 200 && resp.StatusCode < 300
}
