package a2a

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// PublicAgentStore is the narrow storage contract required to serve the well-known public Agent Card.
type PublicAgentStore interface {
	ListPublicA2AAgents(ctx context.Context) ([]*domain.A2AAgent, error)
}

// OutboxStore is the narrow storage contract required by OutboxWorker.
type OutboxStore interface {
	ClaimPendingA2AOutboxEvents(ctx context.Context, limit int) ([]*domain.A2AOutboxEvent, error)
	UpdateA2AOutboxEvent(ctx context.Context, ev *domain.A2AOutboxEvent) error
	GetA2APushNotificationConfig(ctx context.Context, taskID string) (*domain.A2APushNotificationConfig, error)
}

// StreamPublisherStore is the narrow storage contract required by StreamPublisher.
type StreamPublisherStore interface {
	ClaimPendingA2AStreamPublications(ctx context.Context, limit int) ([]*domain.A2AStreamPublication, error)
	MarkA2AStreamPublicationSuccess(ctx context.Context, id string) error
}

// StreamSubscriberStore is the narrow storage contract required by StreamSubscriber.
type StreamSubscriberStore interface {
	GetA2AAgentBySlug(ctx context.Context, orgID, slug string) (*domain.A2AAgent, error)
	GetA2ATask(ctx context.Context, id string) (*domain.A2ATask, error)
	ListA2ATaskEvents(ctx context.Context, taskID string, afterSeq int64, limit int) ([]*domain.A2ATaskEvent, error)
}

// RouterStore is the narrow storage contract required by RouterService, GRPCServer, and OpenAIBridge.
type RouterStore interface {
	StreamSubscriberStore
	GetA2AAgent(ctx context.Context, id string) (*domain.A2AAgent, error)
	CreateA2ATask(ctx context.Context, task *domain.A2ATask) error
	ListA2ATasks(ctx context.Context, agentID, virtualKeyID string, limit int) ([]*domain.A2ATask, error)
	UpdateA2ATaskState(ctx context.Context, id, state, outputMsgJSON string, costDeltaMicros int64) error
	AppendA2ATaskEvent(ctx context.Context, taskID, eventType, payloadJSON string) (*domain.A2ATaskEvent, error)
	SetA2APushNotificationConfig(ctx context.Context, cfg *domain.A2APushNotificationConfig) error
	GetA2APushNotificationConfig(ctx context.Context, taskID string) (*domain.A2APushNotificationConfig, error)
	CreateA2AOutboxEvent(ctx context.Context, ev *domain.A2AOutboxEvent) error
	RecordAuditLog(ctx context.Context, log *domain.AuditLog) error
}
