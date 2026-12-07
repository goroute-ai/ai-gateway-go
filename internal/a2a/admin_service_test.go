package a2a

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func newTestA2AAdminService(t *testing.T, audited *[]string) (*storage.MemoryRepository, *AdminService, AdminAuthorizer) {
	t.Helper()
	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault("a2a-admin-test-master-secret-32b")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	svc := NewAdminService(AdminServiceDeps{
		Store:        repo,
		Vault:        vault,
		DefaultOrgID: "org_default",
		AuditDiff: func(_ context.Context, _, action, _, _ string, _ map[string]any, _, _ any) {
			if audited != nil {
				*audited = append(*audited, action)
			}
		},
	})
	allowAll := func(orgID string, _ bool) (*domain.OperatorContext, error) {
		return &domain.OperatorContext{
			ActorID: "admin_1",
			Role:    domain.OperatorRolePlatformAdmin,
			OrgID:   orgID,
		}, nil
	}
	return repo, svc, allowAll
}

func TestAdminServiceAgentLifecycle(t *testing.T) {
	ctx := context.Background()
	var audited []string
	_, svc, allowAll := newTestA2AAdminService(t, &audited)

	agent, err := svc.CreateAgent(ctx, CreateAgentInput{
		Name:        "Planner",
		Slug:        "planner",
		EndpointURL: "https://agent.example.com/a2a",
		AuthType:    "bearer",
		AuthSecret:  "synthetic-token-value",
	}, allowAll)
	if err != nil {
		t.Fatalf("CreateAgent failed: %v", err)
	}
	if agent.OrgID != "org_default" || agent.TaskVisibilityMode != domain.TaskVisibilityKeyStrict || agent.MaxTaskIterations != 50 {
		t.Fatalf("unexpected defaults on agent: %+v", agent)
	}
	if agent.EncryptedAuthSecret == "" || agent.EncryptedAuthDEK == "" {
		t.Fatalf("expected encrypted auth secret to be populated")
	}

	_, dupErr := svc.CreateAgent(ctx, CreateAgentInput{
		Name:        "Duplicate",
		Slug:        "planner",
		EndpointURL: "https://agent.example.com/a2a",
	}, allowAll)
	if gwErr, ok := errors.AsType[*domain.GatewayError](dupErr); !ok || gwErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %v", dupErr)
	}

	listed, err := svc.ListAgents(ctx, "", allowAll)
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 listed agent, got len=%d err=%v", len(listed), err)
	}
	fetched, err := svc.GetAgent(ctx, agent.ID, allowAll)
	if err != nil || fetched.ID != agent.ID {
		t.Fatalf("GetAgent failed: agent=%v err=%v", fetched, err)
	}
	killed, err := svc.SetKillSwitch(ctx, agent.ID, true, "incident", allowAll)
	if err != nil || !killed.IsKilled {
		t.Fatalf("SetKillSwitch failed: killed=%v err=%v", killed, err)
	}
	if len(audited) != 2 {
		t.Fatalf("expected 2 audit actions, got %v", audited)
	}
}

func TestAdminServicePushConfig(t *testing.T) {
	ctx := context.Background()
	var audited []string
	repo, svc, allowAll := newTestA2AAdminService(t, &audited)

	task := &domain.A2ATask{
		ID:      "task_admin_1",
		OrgID:   "org_default",
		AgentID: "agent_1",
		State:   "submitted",
	}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatalf("CreateA2ATask failed: %v", err)
	}
	pushCfg, err := svc.SetPushConfig(ctx, SetPushConfigInput{
		TaskID:    task.ID,
		TargetURL: "https://hooks.example.com/a2a",
		AuthToken: "synthetic-webhook-token",
	}, allowAll)
	if err != nil {
		t.Fatalf("SetPushConfig failed: %v", err)
	}
	if pushCfg.TaskID != task.ID || pushCfg.AuthToken == "" {
		t.Fatalf("unexpected push config: %+v", pushCfg)
	}
	if len(audited) != 1 {
		t.Fatalf("expected 1 audit action, got %v", audited)
	}
}
