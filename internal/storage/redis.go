package storage

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sony/gobreaker/v2"
)

// InvalidationChannel is the Redis Pub/Sub channel used to broadcast auth,
// policy, and deployment cache invalidation events across replicas.
const InvalidationChannel = "gw:events:invalidation"

// InvalidationEvent is broadcast over Redis Pub/Sub whenever a VirtualKey, Policy, or Deployment changes.
type InvalidationEvent struct {
	Type       string `json:"type,omitempty"`
	EntityType string `json:"entity_type,omitempty"`
	KeyHash    string `json:"key_hash,omitempty"`
	EntityID   string `json:"entity_id,omitempty"`
	OrgID      string `json:"org_id,omitempty"`
}

// RedisFabric wraps a go-redis UniversalClient with a circuit breaker so Redis degradation never blocks hot-path inference.
type RedisFabric struct {
	client                      redis.UniversalClient
	mutationClient              redis.UniversalClient
	cb                          *gobreaker.CircuitBreaker[any]
	invalidationPublishFailures atomic.Int64
}

// NewRedisFabric creates a RedisFabric for a single Redis endpoint, preserving backward compatibility.
func NewRedisFabric(addr, password string, db int) *RedisFabric {
	if addr == "" {
		return NewRedisFabricWithOptions(nil)
	}
	return NewRedisFabricWithOptions(&redis.UniversalOptions{
		Addrs:    []string{addr},
		Password: password,
		DB:       db,
	})
}

// NewRedisFabricWithOptions creates a RedisFabric backed by redis.NewUniversalClient,
// supporting standalone Redis, Redis Cluster (multiple Addrs), and Redis Sentinel (MasterName).
func NewRedisFabricWithOptions(opts *redis.UniversalOptions) *RedisFabric {
	var rdb redis.UniversalClient
	var mutationClient redis.UniversalClient
	if opts != nil && len(opts.Addrs) > 0 {
		o := *opts
		// Honor caller context deadlines (both short per-request bounds such as
		// rate_limit.redis_timeout=50ms and longer caller overrides) rather than
		// silently replacing ctx with context.Background() inside go-redis.
		o.ContextTimeoutEnabled = true
		if o.DialTimeout == 0 {
			o.DialTimeout = 500 * time.Millisecond
		}
		if o.ReadTimeout == 0 {
			o.ReadTimeout = 2 * time.Second
		}
		if o.WriteTimeout == 0 {
			o.WriteTimeout = 2 * time.Second
		}
		if o.PoolSize == 0 {
			o.PoolSize = 128
		}
		rdb = redis.NewUniversalClient(&o)
		mutationOpts := o
		mutationOpts.MaxRetries = -1
		// Cluster processing has its own retry loop around the node clients.
		mutationOpts.MaxRedirects = -1
		mutationClient = redis.NewUniversalClient(&mutationOpts)
	}
	cb := gobreaker.NewCircuitBreaker[any](gobreaker.Settings{
		Name:        "redis-fabric",
		MaxRequests: 3,
		Interval:    30 * time.Second,
		Timeout:     10 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 5
		},
		IsSuccessful: func(err error) bool {
			return err == nil || errors.Is(err, redis.Nil)
		},
	})
	return &RedisFabric{client: rdb, mutationClient: mutationClient, cb: cb}
}

// Client returns the underlying UniversalClient, or nil when Redis is disabled.
func (f *RedisFabric) Client() redis.UniversalClient {
	if f == nil {
		return nil
	}
	return f.client
}

// AddHook registers an observability hook on both the read and no-retry
// mutation clients so callers can account for every Redis round-trip.
func (f *RedisFabric) AddHook(hook redis.Hook) {
	if f == nil || hook == nil {
		return
	}
	if f.client != nil {
		f.client.AddHook(hook)
	}
	if f.mutationClient != nil {
		f.mutationClient.AddHook(hook)
	}
}

// Close closes both the ordinary and no-retry mutation clients.
func (f *RedisFabric) Close() error {
	if f == nil {
		return nil
	}
	var firstErr error
	if f.client != nil {
		firstErr = f.client.Close()
	}
	if f.mutationClient != nil {
		if err := f.mutationClient.Close(); firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CBState returns the Redis circuit breaker state label ("closed", "half_open", or "open").
func (f *RedisFabric) CBState() string {
	switch f.CBStateCode() {
	case 1:
		return "half_open"
	case 2:
		return "open"
	default:
		return "closed"
	}
}

// CBStateCode returns the Redis circuit breaker state as an integer code:
// 0 = closed, 1 = half_open, 2 = open.
func (f *RedisFabric) CBStateCode() int {
	if f == nil || f.cb == nil {
		return 0
	}
	switch f.cb.State() {
	case gobreaker.StateHalfOpen:
		return 1
	case gobreaker.StateOpen:
		return 2
	default:
		return 0
	}
}

// Ping checks Redis connectivity.
func (f *RedisFabric) Ping(ctx context.Context) error {
	if f == nil || f.client == nil {
		return redis.Nil
	}
	_, err := f.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Ping(ctx).Result()
	})
	return err
}

// Execute runs a Redis operation protected by the circuit breaker.
func (f *RedisFabric) Execute(fn func(rdb redis.UniversalClient) (any, error)) (any, error) {
	if f == nil || f.client == nil {
		return nil, redis.Nil
	}
	return f.cb.Execute(func() (any, error) {
		return fn(f.client)
	})
}

// InvalidationPublishFailures returns the cumulative count of failed Redis Pub/Sub
// invalidation broadcasts observed by this RedisFabric.
func (f *RedisFabric) InvalidationPublishFailures() int64 {
	if f == nil {
		return 0
	}
	return f.invalidationPublishFailures.Load()
}

// ExecuteMutation runs a non-idempotent write through a dedicated client with automatic retries disabled.
// A lost response is reported to the caller instead of replaying the mutation.
func (f *RedisFabric) ExecuteMutation(fn func(rdb redis.UniversalClient) (any, error)) (any, error) {
	if f == nil || f.mutationClient == nil {
		return nil, redis.Nil
	}
	return f.cb.Execute(func() (any, error) {
		return fn(f.mutationClient)
	})
}

// PublishInvalidation broadcasts a cache eviction hint to all gateway pods,
// recording failures via structured logs and telemetry counters.
func (f *RedisFabric) PublishInvalidation(ctx context.Context, ev InvalidationEvent) {
	_ = f.PublishInvalidationWithErr(ctx, ev)
}

// PublishInvalidationWithErr broadcasts a cache eviction hint to all gateway pods
// and returns any serialization or Redis transport error.
func (f *RedisFabric) PublishInvalidationWithErr(ctx context.Context, ev InvalidationEvent) error {
	if f == nil || f.client == nil {
		return nil
	}
	b, err := json.Marshal(ev)
	if err != nil {
		f.invalidationPublishFailures.Add(1)
		slog.WarnContext(ctx, "Failed to marshal Redis invalidation event",
			slog.String("component", "redis"),
			slog.String("event_type", ev.Type),
			slog.String("error", err.Error()),
		)
		return err
	}
	_, err = f.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Publish(ctx, InvalidationChannel, b).Result()
	})
	if err != nil {
		f.invalidationPublishFailures.Add(1)
		slog.WarnContext(ctx, "Failed to publish Redis invalidation event",
			slog.String("component", "redis"),
			slog.String("event_type", ev.Type),
			slog.String("error", err.Error()),
		)
		return err
	}
	return nil
}
