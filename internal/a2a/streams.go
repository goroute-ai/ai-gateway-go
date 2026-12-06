package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

const (
	a2aStreamLegacyEnvelopeMetric = "a2a_stream_legacy_envelope_total"
	a2aStreamNoRedisPollInterval  = 500 * time.Millisecond
)

var (
	a2aLegacyEnvelopes atomic.Int64

	a2aLegacyEnvelopeMetricOnce sync.Once
	a2aLegacyEnvelopeMetric     metric.Int64Counter
)

// recordLegacyStreamEnvelope increments the rolling-upgrade compatibility counter
// for A2A live-stream payloads decoded through the pre-v1 legacy path.
func recordLegacyStreamEnvelope(ctx context.Context) {
	a2aLegacyEnvelopes.Add(1)
	a2aLegacyEnvelopeMetricOnce.Do(func() {
		counter, err := otel.Meter("goroute/a2a").Int64Counter(
			a2aStreamLegacyEnvelopeMetric,
			metric.WithDescription("A2A live-stream payloads decoded through the legacy pre-v1 compatibility path."),
			metric.WithUnit("{envelope}"),
		)
		if err == nil {
			a2aLegacyEnvelopeMetric = counter
		}
	})
	if a2aLegacyEnvelopeMetric == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a2aLegacyEnvelopeMetric.Add(ctx, 1)
}

// legacyA2AStreamEnvelopeCount reports how many legacy envelopes were decoded in
// this process (used by compatibility regression tests).
func legacyA2AStreamEnvelopeCount() int64 {
	return a2aLegacyEnvelopes.Load()
}

// DecodeA2AStreamEnvelope decodes the versioned v1 A2A live-stream envelope and,
// for one rolling-upgrade release, the legacy unversioned event shape. The bool
// result reports whether the legacy compatibility path was used.
func DecodeA2AStreamEnvelope(raw []byte) (*domain.A2AStreamEnvelope, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false, fmt.Errorf("empty A2A stream payload")
	}
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false, fmt.Errorf("decode A2A stream payload: %w", err)
	}
	if probe.Version == domain.A2AStreamEnvelopeVersion {
		var envelope domain.A2AStreamEnvelope
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, false, fmt.Errorf("decode A2A stream envelope: %w", err)
		}
		if envelope.EventID == "" || envelope.EventSeq <= 0 || envelope.TaskID == "" || len(envelope.Payload) == 0 {
			return nil, false, fmt.Errorf("invalid A2A stream envelope")
		}
		return &envelope, false, nil
	}
	if probe.Version != 0 {
		return nil, false, fmt.Errorf("unsupported A2A stream envelope version %d", probe.Version)
	}
	var legacy struct {
		EventSeq  int64  `json:"event_seq"`
		EventType string `json:"event_type"`
		State     string `json:"state"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, false, fmt.Errorf("decode legacy A2A stream payload: %w", err)
	}
	if legacy.EventSeq <= 0 || legacy.EventType == "" {
		return nil, false, fmt.Errorf("invalid legacy A2A stream payload")
	}
	return &domain.A2AStreamEnvelope{
		Version:   domain.A2AStreamEnvelopeVersion,
		EventSeq:  legacy.EventSeq,
		EventType: legacy.EventType,
		State:     legacy.State,
		Payload:   append(json.RawMessage(nil), raw...),
	}, true, nil
}

// StreamSubscriber implements the robust "Subscribe-First" SSE protocol for A2A tasks.
type StreamSubscriber struct {
	repo           StreamSubscriberStore
	redis          *storage.RedisFabric
	bufferCapacity int
}

// NewStreamSubscriber constructs a StreamSubscriber.
func NewStreamSubscriber(repo StreamSubscriberStore, redis *storage.RedisFabric) *StreamSubscriber {
	return &StreamSubscriber{
		repo:           repo,
		redis:          redis,
		bufferCapacity: 256,
	}
}

// SetBufferCapacity overrides the live-event buffer size. Non-positive values
// are ignored so the built-in default remains in effect.
func (s *StreamSubscriber) SetBufferCapacity(capacity int) {
	if s == nil || capacity <= 0 {
		return
	}
	s.bufferCapacity = capacity
}

// GetAgentBySlug looks up an A2A agent by org and slug using the subscriber's narrow store.
func (s *StreamSubscriber) GetAgentBySlug(ctx context.Context, orgID, slug string) (*domain.A2AAgent, error) {
	if s == nil || s.repo == nil {
		return nil, errors.New("a2a stream subscriber store unavailable")
	}
	return s.repo.GetA2AAgentBySlug(ctx, orgID, slug)
}

// SubscribeTaskStream handles `GET /a2a/v1/agents/{agentSlug}/tasks/{taskID}:subscribe`.
func (s *StreamSubscriber) SubscribeTaskStream(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	agentSlug string,
	taskID string,
	visibilityMode string,
) {
	if s.repo == nil || idCtx == nil || strings.TrimSpace(agentSlug) == "" {
		http.Error(w, fmt.Sprintf("Task %q not found", taskID), http.StatusNotFound)
		return
	}
	ag, err := s.repo.GetA2AAgentBySlug(r.Context(), idCtx.OrgID, agentSlug)
	if err != nil || ag == nil || ag.ID == "" {
		http.Error(w, fmt.Sprintf("Task %q not found", taskID), http.StatusNotFound)
		return
	}
	s.SubscribeTaskStreamForAgent(w, r, idCtx, ag.ID, agentSlug, taskID, visibilityMode)
}

// SubscribeTaskStreamForAgent handles `GET /a2a/v1/agents/{agentSlug}/tasks/{taskID}:subscribe`
// while strictly enforcing that expectedAgentID is non-empty and matches task.AgentID.
func (s *StreamSubscriber) SubscribeTaskStreamForAgent(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	expectedAgentID string,
	agentSlug string,
	taskID string,
	visibilityMode string,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	ctx := r.Context()

	if strings.TrimSpace(expectedAgentID) == "" || s.repo == nil {
		http.Error(w, fmt.Sprintf("Task %q not found", taskID), http.StatusNotFound)
		return
	}

	// Verify task existence, agent ownership, and visibility
	task, err := s.repo.GetA2ATask(ctx, taskID)
	if err != nil || task == nil || task.AgentID != expectedAgentID {
		http.Error(w, fmt.Sprintf("Task %q not found", taskID), http.StatusNotFound)
		return
	}

	if !CheckTaskVisibility(task, idCtx, visibilityMode) {
		http.Error(w, fmt.Sprintf("Task %q not found", taskID), http.StatusNotFound)
		return
	}

	// Determine starting sequence: check Last-Event-ID or query param after_seq
	var afterSeq int64 = 0
	if lastEvID := r.Header.Get("Last-Event-ID"); lastEvID != "" {
		if seq, err := strconv.ParseInt(strings.TrimSpace(lastEvID), 10, 64); err == nil {
			afterSeq = seq
		}
	} else if qSeq := r.URL.Query().Get("after_seq"); qSeq != "" {
		if seq, err := strconv.ParseInt(strings.TrimSpace(qSeq), 10, 64); err == nil {
			afterSeq = seq
		}
	}

	// 1. Subscribe to Redis FIRST (buffer incoming events while backfilling)
	channelName := fmt.Sprintf("gw:a2a:events:%s", taskID)
	bufferCapacity := s.bufferCapacity
	if bufferCapacity <= 0 {
		bufferCapacity = 256
	}
	liveEventCh := make(chan []byte, bufferCapacity)
	var pubsub *redis.PubSub

	if s.redis != nil {
		_, _ = s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			pubsub = rdb.Subscribe(ctx, channelName)
			return nil, nil
		})
		if pubsub != nil {
			defer func() { _ = pubsub.Close() }()
			go func() {
				ch := pubsub.Channel()
				for msg := range ch {
					select {
					case liveEventCh <- []byte(msg.Payload):
					default:
					}
				}
			}()
		}
	}

	// Set SSE Headers
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Send initial connection comment
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	// 2. Backfill historical events from persistent database snapshot
	lastSentSeq := afterSeq
	historicalEvents, _ := s.repo.ListA2ATaskEvents(ctx, taskID, afterSeq, 1000)
	for _, ev := range historicalEvents {
		s.writeSSEEvent(w, ev.EventSeq, ev.EventType, ev.PayloadJSON)
		flusher.Flush()
		if ev.EventSeq > lastSentSeq {
			lastSentSeq = ev.EventSeq
		}
	}

	if isTerminalTaskStateString(task.State) {
		return
	}

	// A configured-but-unavailable Redis subscriber degrades to DB polling as well.
	redisLive := pubsub != nil
	pollInterval := 15 * time.Second
	if !redisLive {
		// Without Redis, tail the durable event log directly so no-Redis deployments
		// still receive ordered live events and terminate on terminal task states.
		pollInterval = a2aStreamNoRedisPollInterval
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	// 3. Process buffered live events & live tail
	for {
		select {
		case <-ctx.Done():
			return

		case payloadBytes, ok := <-liveEventCh:
			if !ok {
				return
			}
			liveEv, legacy, decodeErr := DecodeA2AStreamEnvelope(payloadBytes)
			if decodeErr != nil {
				continue
			}
			if legacy {
				recordLegacyStreamEnvelope(ctx)
			}
			if liveEv.TaskID != "" && liveEv.TaskID != taskID {
				continue
			}

			// Deduplicate: ignore events already sent in the historical backfill
			if liveEv.EventSeq <= lastSentSeq {
				continue
			}

			// Gap detection: if live event skipped a sequence, backfill missing gap from DB
			if liveEv.EventSeq > lastSentSeq+1 {
				gapEvents, err := s.repo.ListA2ATaskEvents(ctx, taskID, lastSentSeq, int(liveEv.EventSeq-lastSentSeq))
				if err != nil {
					continue
				}
				for _, gev := range gapEvents {
					s.writeSSEEvent(w, gev.EventSeq, gev.EventType, gev.PayloadJSON)
					if gev.EventSeq > lastSentSeq {
						lastSentSeq = gev.EventSeq
					}
				}
				flusher.Flush()
			}

			// Gap recovery may include the live event itself; never emit it twice.
			if liveEv.EventSeq <= lastSentSeq {
				continue
			}
			s.writeSSEEvent(w, liveEv.EventSeq, liveEv.EventType, string(liveEv.Payload))
			flusher.Flush()
			lastSentSeq = liveEv.EventSeq

			if isTerminalTaskStateString(liveEv.State) {
				return
			}
			if latestTask, err := s.repo.GetA2ATask(ctx, taskID); err == nil && latestTask != nil && isTerminalTaskStateString(latestTask.State) {
				return
			}

		case <-ticker.C:
			if !redisLive {
				events, err := s.repo.ListA2ATaskEvents(ctx, taskID, lastSentSeq, 1000)
				if err != nil {
					continue
				}
				emitted := false
				for _, ev := range events {
					if ev.EventSeq <= lastSentSeq {
						continue
					}
					s.writeSSEEvent(w, ev.EventSeq, ev.EventType, ev.PayloadJSON)
					lastSentSeq = ev.EventSeq
					emitted = true
				}
				if emitted {
					flusher.Flush()
				}
				if latestTask, err := s.repo.GetA2ATask(ctx, taskID); err == nil && latestTask != nil && isTerminalTaskStateString(latestTask.State) {
					return
				}
				continue
			}
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
			if latestTask, err := s.repo.GetA2ATask(ctx, taskID); err == nil && latestTask != nil && isTerminalTaskStateString(latestTask.State) {
				return
			}
		}
	}
}

func (s *StreamSubscriber) writeSSEEvent(w http.ResponseWriter, seq int64, eventType, payload string) {
	if eventType == "" {
		eventType = "message"
	}
	_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", seq, eventType, strings.ReplaceAll(payload, "\n", " "))
}

func isTerminalTaskStateString(state string) bool {
	switch state {
	case domain.A2ATaskStateCompleted, domain.A2ATaskStateFailed, domain.A2ATaskStateCanceled, "rejected":
		return true
	default:
		return false
	}
}
