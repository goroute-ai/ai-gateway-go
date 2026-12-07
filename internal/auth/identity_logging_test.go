package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

func TestWithIdentityAndOperatorEnrichStructuredLogs(t *testing.T) {
	t.Parallel()

	t.Run("WithIdentity populates tenant log attributes", func(t *testing.T) {
		var buf bytes.Buffer
		l := logger.New(logger.Config{Level: "info", Format: "json", Output: &buf})
		ctx := auth.WithIdentity(context.Background(), &domain.IdentityContext{
			OrgID:        "org_alpha",
			TeamID:       "team_beta",
			VirtualKeyID: "vk_gamma",
			KeyPrefix:    "sk-gw-abc",
			UserID:       "usr_delta",
		})
		l.InfoContext(ctx, "authenticated request")

		var got map[string]any
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal log: %v", err)
		}
		if got["org_id"] != "org_alpha" || got["team_id"] != "team_beta" || got["virtual_key_id"] != "vk_gamma" || got["key_prefix"] != "sk-gw-abc" || got["user_id"] != "usr_delta" {
			t.Fatalf("unexpected identity attributes: %+v", got)
		}
	})

	t.Run("WithOperator populates operator log attributes", func(t *testing.T) {
		var buf bytes.Buffer
		l := logger.New(logger.Config{Level: "info", Format: "json", Output: &buf})
		ctx := auth.WithOperator(context.Background(), &domain.OperatorContext{
			OrgID:   "org_ops",
			TeamID:  "team_ops",
			ActorID: "op_actor_7",
		})
		l.InfoContext(ctx, "operator action")

		var got map[string]any
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal log: %v", err)
		}
		if got["org_id"] != "org_ops" || got["team_id"] != "team_ops" || got["user_id"] != "op_actor_7" {
			t.Fatalf("unexpected operator attributes: %+v", got)
		}
	})
}
