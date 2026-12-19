package a2a

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

// StreamPublisher is a resilient background daemon that drains unpublished A2A task stream
// publications from PostgreSQL and broadcasts them to Redis Pub/Sub channels.
type StreamPublisher struct {
	repo     StreamPublisherStore
	redis    *storage.RedisFabric
	interval time.Duration
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// NewStreamPublisher constructs a new StreamPublisher worker.
func NewStreamPublisher(repo StreamPublisherStore, redis *storage.RedisFabric, interval time.Duration) *StreamPublisher {
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	return &StreamPublisher{
		repo:     repo,
		redis:    redis,
		interval: interval,
		stopCh:   make(chan struct{}),
	}
}

// Start launches the background publishing loop when Redis is configured.
func (p *StreamPublisher) Start(ctx context.Context) {
	if p == nil || p.redis == nil || p.redis.Client() == nil {
		logger.DebugContext(ctx, "A2A stream publisher skipped: Redis is not configured")
		return
	}
	p.wg.Add(1)
	go p.run(ctx)
}

// Stop cleanly drains and halts the background publishing loop.
func (p *StreamPublisher) Stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	p.wg.Wait()
}

func (p *StreamPublisher) run(ctx context.Context) {
	defer p.wg.Done()
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-ticker.C:
			if err := p.PublishPending(ctx); err != nil {
				logger.WarnContext(ctx, "A2A stream publication failed", slog.Any("error", err))
			}
		}
	}
}

// PublishPending drains pending publications and broadcasts them to Redis (exported for deterministic tests).
func (p *StreamPublisher) PublishPending(ctx context.Context) error {
	if p.redis == nil || p.redis.Client() == nil {
		return errors.New("A2A stream publisher requires Redis")
	}
	pubs, err := p.repo.ClaimPendingA2AStreamPublications(ctx, 100)
	if err != nil {
		return err
	}
	if len(pubs) == 0 {
		return nil
	}

	var publishErrors []error
	for _, pub := range pubs {
		channel := fmt.Sprintf("gw:a2a:events:%s", pub.TaskID)
		_, err := p.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.Publish(ctx, channel, pub.PayloadJSON).Result()
		})
		if err != nil {
			logger.WarnContext(ctx, "failed to publish A2A stream event to redis",
				slog.String("publication_id", pub.ID), slog.String("task_id", pub.TaskID),
				slog.Int64("event_seq", pub.EventSeq), slog.Any("error", err),
			)
			publishErrors = append(publishErrors, fmt.Errorf("publish A2A event %s: %w", pub.ID, err))
			continue
		}
		if err := p.repo.MarkA2AStreamPublicationSuccess(ctx, pub.ID); err != nil {
			publishErrors = append(publishErrors, fmt.Errorf("acknowledge A2A publication %s: %w", pub.ID, err))
		}
	}
	return errors.Join(publishErrors...)
}
