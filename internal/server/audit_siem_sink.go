package server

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
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func (s *GatewayServer) recordAuditLog(ctx context.Context, log *domain.AuditLog) {
	if s != nil && s.repo != nil {
		logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, log))
	}
}

func logAuditPersistenceError(ctx context.Context, err error) {
	if err != nil {
		slog.WarnContext(ctx, "audit persistence or durable SIEM enqueue failed", "error", redaction.Error(err))
	}
}

// AuditSIEMSinkConfig configures durable batched audit log export to an external SIEM webhook.
type AuditSIEMSinkConfig struct {
	URL           string
	Secret        string
	AuthHeader    string
	BatchSize     int
	FlushInterval time.Duration
	Timeout       time.Duration
	MaxQueueSize  int
}

// AuditSIEMSink delivers a durable, sanitized, asynchronous copy of administrative audit records.
type AuditSIEMSink struct {
	url           string
	secret        string
	authHeader    string
	batchSize     int
	flushInterval time.Duration
	timeout       time.Duration
	lease         time.Duration
	maxQueueSize  int
	maxAttempts   int
	httpClient    *http.Client
	repo          storage.Repository
	owner         string

	notify    chan struct{}
	delivered atomic.Int64
	failed    atomic.Int64
	dropped   atomic.Int64

	processMu sync.Mutex
	stopOnce  sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// NewAuditSIEMSink creates and starts a durable SIEM webhook sink.
func NewAuditSIEMSink(cfg AuditSIEMSinkConfig, netPolicy *network.Policy, repo storage.Repository) *AuditSIEMSink {
	url := strings.TrimSpace(cfg.URL)
	if url == "" || repo == nil {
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
	sink := &AuditSIEMSink{
		url: url, secret: strings.TrimSpace(cfg.Secret), authHeader: strings.TrimSpace(cfg.AuthHeader),
		batchSize: batchSize, flushInterval: flushInterval, timeout: timeout,
		lease: max(15*time.Second, 2*timeout), maxQueueSize: queueSize, maxAttempts: 8,
		httpClient: client, repo: repo, owner: uuid.NewString(), notify: make(chan struct{}, 1),
		stopCh: make(chan struct{}), doneCh: make(chan struct{}),
	}
	go sink.loop()
	return sink
}

// Enqueue durably persists a sanitized audit event before returning success.
func (s *AuditSIEMSink) Enqueue(log *domain.AuditLog) error {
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
	if err := s.repo.EnqueueAuditSIEMEvent(enqueueCtx, &cp, s.maxQueueSize); err != nil {
		s.dropped.Add(1)
		return fmt.Errorf("persist audit SIEM event: %w", err)
	}
	select {
	case s.notify <- struct{}{}:
	default:
	}
	return nil
}

// Stats returns delivery, failed-attempt, and enqueue-rejection counters.
func (s *AuditSIEMSink) Stats() (delivered, failed, dropped int64) {
	if s == nil {
		return 0, 0, 0
	}
	return s.delivered.Load(), s.failed.Load(), s.dropped.Load()
}

// OutboxStats returns current durable pending and dead-letter depths.
func (s *AuditSIEMSink) OutboxStats(ctx context.Context) (pending, deadLetter int64, err error) {
	if s == nil || s.repo == nil {
		return 0, 0, nil
	}
	return s.repo.CountAuditSIEMEvents(ctx)
}

// Flush processes one leased batch. Failed deliveries remain durable for retry or dead-lettering.
func (s *AuditSIEMSink) Flush(ctx context.Context) error {
	if s == nil || s.repo == nil {
		return nil
	}
	s.processMu.Lock()
	defer s.processMu.Unlock()
	events, err := s.repo.ClaimAuditSIEMEvents(ctx, s.owner, s.batchSize, s.lease)
	if err != nil {
		return fmt.Errorf("claim audit SIEM events: %w", err)
	}
	if len(events) == 0 {
		return nil
	}
	ids := make([]string, len(events))
	logs := make([]*domain.AuditLog, len(events))
	maxAttempt := 0
	for i, event := range events {
		ids[i] = event.ID
		logs[i] = event.Log
		maxAttempt = max(maxAttempt, event.AttemptCount)
	}
	if err := s.repo.RenewAuditSIEMLease(ctx, s.owner, ids, s.lease); err != nil {
		return fmt.Errorf("renew audit SIEM lease: %w", err)
	}
	if err := s.deliverBatch(ctx, logs, ids); err != nil {
		s.failed.Add(int64(len(events)))
		exponent := min(max(maxAttempt-1, 0), 20)
		retryAt := time.Now().UTC().Add((time.Duration(1) << exponent) * 200 * time.Millisecond)
		maxAttempts := s.maxAttempts
		if maxAttempts <= 0 {
			maxAttempts = 8
		}
		retryCtx, cancel := context.WithTimeout(context.Background(), max(s.timeout, 5*time.Second))
		retryErr := s.repo.RetryAuditSIEMEvents(retryCtx, s.owner, ids, errors.New(redaction.Error(err)), retryAt, maxAttempts)
		cancel()
		if retryErr != nil {
			return errors.Join(err, fmt.Errorf("persist audit SIEM retry: %w", retryErr))
		}
		return err
	}
	if err := s.repo.MarkAuditSIEMEventsDelivered(ctx, s.owner, ids); err != nil {
		s.failed.Add(int64(len(events)))
		return fmt.Errorf("acknowledge audit SIEM events: %w", err)
	}
	s.delivered.Add(int64(len(events)))
	return nil
}

// Close attempts one final flush and stops the worker. Unacknowledged events remain durable.
func (s *AuditSIEMSink) Close(ctx context.Context) error {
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

func (s *AuditSIEMSink) loop() {
	defer close(s.doneCh)
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.notify:
			if err := s.Flush(context.Background()); err != nil {
				slog.Warn("audit SIEM durable flush failed", "error", redaction.Error(err))
			}
		case <-ticker.C:
			if err := s.Flush(context.Background()); err != nil {
				slog.Warn("audit SIEM durable flush failed", "error", redaction.Error(err))
			}
		case <-s.stopCh:
			return
		}
	}
}

func (s *AuditSIEMSink) deliveryFailure(err error) error {
	safeErr := errors.New(redaction.Error(err))
	slog.Warn("audit SIEM webhook batch delivery failed", "url", redaction.URL(s.url), "error", safeErr)
	return safeErr
}

func (s *AuditSIEMSink) deliverBatch(ctx context.Context, batch []*domain.AuditLog, ids []string) error {
	if len(batch) == 0 {
		return nil
	}
	if len(ids) != len(batch) {
		return errors.New("audit SIEM batch identity mismatch")
	}
	batchDigest := sha256.Sum256([]byte(strings.Join(ids, ",")))
	batchID := hex.EncodeToString(batchDigest[:])
	body, err := json.Marshal(map[string]any{
		"source": "goroute-ai-gateway", "timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"batch_id": batchID, "events": batch,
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
