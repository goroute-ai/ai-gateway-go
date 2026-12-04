package a2a

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/protobuf/types/known/structpb"
)

func messageCostResponse(value float64) *pb.SendMessageResponse {
	return &pb.SendMessageResponse{
		Payload: &pb.SendMessageResponse_Message{
			Message: &pb.Message{
				Metadata: &structpb.Struct{Fields: map[string]*structpb.Value{
					"cost_micros": structpb.NewNumberValue(value),
				}},
			},
		},
	}
}

func TestExtractA2AInvocationCostRejectsNonFiniteAndOverflow(t *testing.T) {
	for name, value := range map[string]float64{
		"negative": -1,
		"nan":      math.NaN(),
		"inf":      math.Inf(1),
		"overflow": 1e30,
	} {
		t.Run(name, func(t *testing.T) {
			got := extractA2AInvocationCostMicros(messageCostResponse(value))
			if got != defaultA2AInvocationCostMicros {
				t.Fatalf("expected unsafe cost %v to fall back to %d, got %d", value, defaultA2AInvocationCostMicros, got)
			}
		})
	}
}

func TestA2ATaskCostPersistsIncrementalDeltasExactlyOnce(t *testing.T) {
	repo := storage.NewMemoryRepository()
	ctx := context.Background()
	task := &domain.A2ATask{
		ID:        "task-cost-delta",
		AgentID:   "agent",
		OrgID:     "org",
		State:     domain.A2ATaskStateSubmitted,
		CreatedAt: time.Now().UTC(),
	}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := repo.UpdateA2ATaskState(ctx, task.ID, domain.A2ATaskStateWorking, "", 100); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
	}
	got, err := repo.GetA2ATask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if got.TotalCostMicros != 300 {
		t.Fatalf("incremental cost sum = %d, want 300 (double counting would yield 600)", got.TotalCostMicros)
	}
}
