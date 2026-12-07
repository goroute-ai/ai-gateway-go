package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// LogPersistenceError logs durable audit or SIEM enqueue errors with secret redaction.
func LogPersistenceError(ctx context.Context, err error) {
	if err != nil {
		logger.WarnContext(ctx, "Audit persistence or durable SIEM enqueue failed",
			slog.String("component", "audit_siem"),
			slog.String("error", redaction.Error(err)),
		)
	}
}

// SIEMSinkConfig configures durable batched audit log export to an external SIEM webhook.
type SIEMSinkConfig struct {
	URL           string
	Secret        string
	AuthHeader    string
	BatchSize     int
	FlushInterval time.Duration
	Timeout       time.Duration
	MaxQueueSize  int
}

// SIEMSink delivers a durable, sanitized, asynchronous copy of administrative
// audit records to an SSRF-protected SIEM webhook with optional HMAC-SHA256 signing.
type SIEMSink struct {
	url           string
	secret        string
	authHeader    string
	batchSize     int
	flushInterval time.Duration
	timeout       time.Duration
	lease         time.Duration
	maxQueueSize  int
	maxAttempts   int
	baseBackoff   time.Duration
	maxBackoff    time.Duration
	retention     time.Duration
	httpClient    *http.Client
	store         SIEMOutboxStore
	owner         string

	notify      chan struct{}
	delivered   atomic.Int64
	failed      atomic.Int64
	dropped     atomic.Int64
	writeErrors atomic.Int64
	pruneTick   atomic.Uint64

	processMu sync.Mutex
	stopOnce  sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// NewSIEMSink creates and starts a durable SIEM webhook sink backed by store
// (defaulting to an in-memory outbox store when omitted).
func NewSIEMSink(cfg SIEMSinkConfig, netPolicy *network.Policy, stores ...SIEMOutboxStore) *SIEMSink {
	var store SIEMOutboxStore
	if len(stores) > 0 {
		store = stores[0]
	} else {
		store = storage.NewMemoryRepository()
	}
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" || store == nil {
		return nil
	}
	batchSize := max(1, min(cfg.BatchSize, 500))
	if cfg.BatchSize <= 0 {
		batchSize = 50
	}
	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = 5 * time.Second
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	queueSize := cfg.MaxQueueSize
	if queueSize <= 0 {
		queueSize = 4096
	}
	client := network.NewNoRedirectHTTPClient(netPolicy)
	client.Timeout = timeout
	sink := &SIEMSink{
		url:           rawURL,
		secret:        strings.TrimSpace(cfg.Secret),
		authHeader:    strings.TrimSpace(cfg.AuthHeader),
		batchSize:     batchSize,
		flushInterval: flushInterval,
		timeout:       timeout,
		lease:         max(15*time.Second, 2*timeout),
		maxQueueSize:  queueSize,
		maxAttempts:   8,
		baseBackoff:   200 * time.Millisecond,
		maxBackoff:    time.Minute,
		retention:     7 * 24 * time.Hour,
		httpClient:    client,
		store:         store,
		owner:         uuid.NewString(),
		notify:        make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	go sink.loop()
	return sink
}

// SetMaxAttempts overrides the maximum delivery attempts before dead-lettering.
func (s *SIEMSink) SetMaxAttempts(maxAttempts int) {
	if s == nil {
		return
	}
	s.processMu.Lock()
	s.maxAttempts = maxAttempts
	s.processMu.Unlock()
}

// NewPassiveSIEMSink constructs a non-looping SIEMSink for deterministic enqueue/capacity testing.
func NewPassiveSIEMSink(store SIEMOutboxStore, maxQueueSize int) *SIEMSink {
	return &SIEMSink{
		store:        store,
		maxQueueSize: maxQueueSize,
		notify:       make(chan struct{}, 1),
	}
}

// NewDeliveryOnlySIEMSink constructs a non-looping SIEMSink for direct DeliverBatch testing.
func NewDeliveryOnlySIEMSink(rawURL string, timeout time.Duration, client *http.Client) *SIEMSink {
	return &SIEMSink{
		url:        rawURL,
		timeout:    timeout,
		httpClient: client,
	}
}

// Enqueue durably persists a sanitized audit event before returning success.
func (s *SIEMSink) Enqueue(log *domain.AuditLog) error {
	if s == nil || log == nil {
		return nil
	}
	cp := *log
	cp.Details = redaction.Map(log.Details)
	cp.BeforeValue = redaction.Map(log.BeforeValue)
	cp.AfterValue = redaction.Map(log.AfterValue)
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = uuid.NewString()
	}
	timeout := s.timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	enqueueCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := s.store.EnqueueAuditSIEMOutboxEvent(enqueueCtx, &cp, s.maxQueueSize); err != nil {
		s.dropped.Add(1)
		s.writeErrors.Add(1)
		return fmt.Errorf("persist audit SIEM event: %w", err)
	}
	select {
	case s.notify <- struct{}{}:
	default:
	}
	return nil
}

// Stats returns delivery, failed-attempt, and enqueue-rejection counters.
func (s *SIEMSink) Stats() (delivered, failed, dropped int64) {
	if s == nil {
		return 0, 0, 0
	}
	return s.delivered.Load(), s.failed.Load(), s.dropped.Load()
}

// WriteErrors returns the cumulative count of durable SIEM enqueue failures.
func (s *SIEMSink) WriteErrors() int64 {
	if s == nil {
		return 0
	}
	return s.writeErrors.Load()
}

// OutboxStats returns current durable pending and dead-letter depths.
func (s *SIEMSink) OutboxStats(ctx context.Context) (pending, deadLetter int64, err error) {
	if s == nil || s.store == nil {
		return 0, 0, nil
	}
	return s.store.GetAuditSIEMOutboxDepths(ctx)
}

// Flush processes one leased batch. Failed deliveries remain durable for retry or dead-lettering.
func (s *SIEMSink) Flush(ctx context.Context) error {
	if s == nil || s.store == nil {
		return nil
	}
	s.maybePruneDelivered()

	s.processMu.Lock()
	defer s.processMu.Unlock()

	events, err := s.store.ClaimAuditSIEMOutboxBatch(ctx, s.owner, s.batchSize, s.lease)
	if err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("claim audit SIEM events: %w", err)
	}
	if len(events) == 0 {
		return nil
	}

	ids, logs, keys, maxAttempt := unpackOutboxBatch(events)
	if err := s.store.RenewAuditSIEMOutboxLease(ctx, s.owner, ids, s.lease); err != nil {
		s.writeErrors.Add(1)
		return fmt.Errorf("renew audit SIEM lease: %w", err)
	}
	renewCtx, stopRenew := context.WithCancel(ctx)
	renewDone := s.renewLeaseDuringDelivery(renewCtx, ids)
	deliverErr := s.DeliverBatch(ctx, logs, keys)
	stopRenew()
	<-renewDone

	if deliverErr != nil {
		return s.handleDeliveryFailure(ids, len(events), maxAttempt, deliverErr)
	}
	if err := s.store.MarkAuditSIEMOutboxDelivered(ctx, s.owner, ids); err != nil {
		s.failed.Add(int64(len(events)))
		s.writeErrors.Add(1)
		return fmt.Errorf("acknowledge audit SIEM events: %w", err)
	}
	s.delivered.Add(int64(len(events)))
	return nil
}

func (s *SIEMSink) maybePruneDelivered() {
	if s.pruneTick.Add(1)%60 != 0 {
		return
	}
	pruneCtx, cancel := context.WithTimeout(context.Background(), max(s.timeout, 5*time.Second))
	defer cancel()
	retention := s.retention
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}
	if _, err := s.store.PruneDeliveredAuditSIEMOutbox(pruneCtx, time.Now().UTC().Add(-retention), 1000); err != nil {
		logger.WarnContext(pruneCtx, "Audit SIEM retention prune failed",
			slog.String("component", "audit_siem"),
			slog.String("error", redaction.Error(err)),
		)
	}
}

func unpackOutboxBatch(events []storage.AuditSIEMOutboxEvent) ([]string, []*domain.AuditLog, []string, int) {
	ids := make([]string, len(events))
	logs := make([]*domain.AuditLog, len(events))
	keys := make([]string, len(events))
	maxAttempt := 0
	for i, event := range events {
		ids[i] = event.ID
		logs[i] = event.Log
		keys[i] = event.IdempotencyKey
		maxAttempt = max(maxAttempt, event.AttemptCount)
	}
	return ids, logs, keys, maxAttempt
}

func (s *SIEMSink) handleDeliveryFailure(ids []string, count, maxAttempt int, deliverErr error) error {
	s.failed.Add(int64(count))
	retryAt := time.Now().UTC().Add(s.retryBackoff(maxAttempt))
	maxAttempts := s.maxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 8
	}
	retryCtx, cancel := context.WithTimeout(context.Background(), max(s.timeout, 5*time.Second))
	defer cancel()
	retryErr := s.store.MarkAuditSIEMOutboxRetry(retryCtx, s.owner, ids, errors.New(redaction.Error(deliverErr)), retryAt, maxAttempts)
	if retryErr != nil {
		s.writeErrors.Add(1)
		return errors.Join(deliverErr, fmt.Errorf("persist audit SIEM retry: %w", retryErr))
	}
	return deliverErr
}

func (s *SIEMSink) renewLeaseDuringDelivery(ctx context.Context, ids []string) <-chan struct{} {
	done := make(chan struct{})
	lease := s.lease
	if lease <= 0 {
		lease = 15 * time.Second
	}
	interval := max(lease/3, 100*time.Millisecond)
	baseCtx := context.WithoutCancel(ctx)
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				renewCtx, cancel := context.WithTimeout(baseCtx, max(s.timeout, time.Second))
				if err := s.store.RenewAuditSIEMOutboxLease(renewCtx, s.owner, ids, lease); err != nil {
					logger.WarnContext(renewCtx, "Audit SIEM lease renewal failed",
						slog.String("component", "audit_siem"),
						slog.String("error", redaction.Error(err)),
					)
				}
				cancel()
			case <-ctx.Done():
				return
			}
		}
	}()
	return done
}

func (s *SIEMSink) retryBackoff(attempt int) time.Duration {
	base := s.baseBackoff
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	exponent := min(max(attempt-1, 0), 20)
	delay := base * (time.Duration(1) << exponent)
	maxBackoff := s.maxBackoff
	if maxBackoff <= 0 {
		maxBackoff = time.Minute
	}
	if delay > maxBackoff || delay <= 0 {
		delay = maxBackoff
	}
	// Sub-linear jitter avoids synchronized retry storms without extending the
	// maximum delay beyond the capped exponential value.
	jitterWindow := delay / 5
	if jitterWindow > 0 {
		//nolint:gosec // G404: non-cryptographic retry backoff jitter.
		delay -= time.Duration(rand.Int64N(int64(jitterWindow)))
	}
	return delay
}

// Close attempts one final flush and stops the worker. Unacknowledged events remain durable.
func (s *SIEMSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	flushErr := s.Flush(ctx)
	s.stopOnce.Do(func() { close(s.stopCh) })
	select {
	case <-s.doneCh:
	case <-ctx.Done():
		flushErr = errors.Join(flushErr, ctx.Err())
	}
	return flushErr
}

func (s *SIEMSink) loop() {
	defer close(s.doneCh)
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.notify:
			if err := s.Flush(context.Background()); err != nil {
				logger.Warn("Audit SIEM durable flush failed",
					slog.String("component", "audit_siem"),
					slog.String("error", redaction.Error(err)),
				)
			}
		case <-ticker.C:
			if err := s.Flush(context.Background()); err != nil {
				logger.Warn("Audit SIEM durable flush failed",
					slog.String("component", "audit_siem"),
					slog.String("error", redaction.Error(err)),
				)
			}
		case <-s.stopCh:
			return
		}
	}
}

func (s *SIEMSink) deliveryFailure(err error) error {
	safeErr := errors.New(redaction.Error(err))
	logger.Warn("Audit SIEM webhook batch delivery failed",
		slog.String("component", "audit_siem"),
		slog.String("url", logger.SanitizeURLForLog(s.url)),
		slog.String("error", logger.SanitizeError(err)),
	)
	return safeErr
}

// DeliverBatch posts one signed, idempotency-keyed batch payload to the configured SIEM webhook.
func (s *SIEMSink) DeliverBatch(ctx context.Context, batch []*domain.AuditLog, keys []string) error {
	if len(batch) == 0 {
		return nil
	}
	if len(keys) != len(batch) {
		return errors.New("audit SIEM batch identity mismatch")
	}
	batchDigest := sha256.Sum256([]byte(strings.Join(keys, ",")))
	batchID := hex.EncodeToString(batchDigest[:])
	body, err := json.Marshal(map[string]any{
		"source":    "goroute-ai-gateway",
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"batch_id":  batchID,
		"events":    batch,
	})
	if err != nil {
		return fmt.Errorf("marshal audit SIEM batch: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", batchID)
	req.Header.Set("X-Gateway-Idempotency-Key", batchID)
	req.Header.Set("X-GoRoute-Batch-ID", batchID)
	if s.authHeader != "" {
		req.Header.Set("Authorization", s.authHeader)
	}
	if s.secret != "" {
		mac := hmac.New(sha256.New, []byte(s.secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-GoRoute-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return s.deliveryFailure(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return s.deliveryFailure(&domain.GatewayError{StatusCode: resp.StatusCode, Message: resp.Status})
}
