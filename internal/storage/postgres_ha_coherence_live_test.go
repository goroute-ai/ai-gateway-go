package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestPostgresHAIndependentReplicasConverge(t *testing.T) {
	ctx := t.Context()
	poolA, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL HA test: %v", err)
	}
	defer poolA.Close()
	poolB, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer poolB.Close()
	if _, err := poolA.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrationsDir(ctx, poolA, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	replicaA, err := NewPostgresRepository(ctx, poolA)
	if err != nil {
		t.Fatal(err)
	}
	replicaB, err := NewPostgresRepository(ctx, poolB)
	if err != nil {
		t.Fatal(err)
	}
	org := &domain.Organization{Name: "M22", Slug: "m22", IsActive: true}
	if err := replicaA.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	mcpServer := &domain.MCPServer{OrgID: org.ID, Name: "M22", Slug: "m22", TransportType: "streamable_http", EndpointURL: "https://mcp.invalid", AuthType: "none", IsActive: true}
	if err := replicaA.CreateMCPServer(ctx, mcpServer); err != nil {
		t.Fatal(err)
	}
	credential := &domain.MCPUserCredential{ServerID: mcpServer.ID, UserID: "user", OrgID: org.ID, EncryptedToken: "old", EncryptedDEK: "dek-old"}
	if err := replicaA.SetMCPUserCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetMCPUserCredential(ctx, mcpServer.ID, "user"); err != nil || got.EncryptedToken != "old" {
		t.Fatalf("initial credential=%+v err=%v", got, err)
	}
	credential.EncryptedToken = "new"
	credential.EncryptedDEK = "dek-new"
	if err := replicaA.SetMCPUserCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetMCPUserCredential(ctx, mcpServer.ID, "user"); err != nil || got.EncryptedToken != "new" || got.EncryptedDEK != "dek-new" {
		t.Fatalf("rotated credential=%+v err=%v", got, err)
	}
	toolset := &domain.MCPToolset{OrgID: org.ID, Name: "old", Slug: "tools", ToolIDs: []string{}, IsActive: true}
	if err := replicaA.CreateMCPToolset(ctx, toolset); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetMCPToolsetBySlug(ctx, org.ID, "tools"); err != nil {
		t.Fatal(err)
	}
	if _, err := poolA.Exec(ctx, `UPDATE mcp_toolsets SET name='new' WHERE id=$1`, toolset.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetMCPToolsetBySlug(ctx, org.ID, "tools"); err != nil || got.Name != "new" {
		t.Fatalf("updated toolset=%+v err=%v", got, err)
	}
	agent := &domain.A2AAgent{OrgID: org.ID, Name: "M22", Slug: "m22", EndpointURL: "https://agent.invalid", IsActive: true}
	if err := replicaA.CreateA2AAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	task := &domain.A2ATask{AgentID: agent.ID, OrgID: org.ID, VirtualKeyID: "key", State: domain.A2ATaskStateWorking, InputMessageJSON: `{}`}
	if err := replicaA.CreateA2ATask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetA2ATask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := replicaA.UpdateA2ATaskState(ctx, task.ID, domain.A2ATaskStateCanceled, `{}`, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetA2ATask(ctx, task.ID); err != nil || got.State != domain.A2ATaskStateCanceled {
		t.Fatalf("canceled task=%+v err=%v", got, err)
	}
	if err := replicaA.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{TaskID: task.ID, TargetURL: "https://old.invalid", AuthToken: "old"}); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetA2APushNotificationConfig(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := replicaA.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{TaskID: task.ID, TargetURL: "https://new.invalid", AuthToken: "new"}); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetA2APushNotificationConfig(ctx, task.ID); err != nil || got.TargetURL != "https://new.invalid" || got.AuthToken != "new" {
		t.Fatalf("updated push config=%+v err=%v", got, err)
	}
	outbox := &domain.A2AOutboxEvent{TaskID: task.ID, TargetURL: "https://new.invalid", PayloadJSON: `{}`, Status: domain.OutboxStatusPending, NextAttemptAt: time.Now().Add(-time.Second)}
	if err := replicaA.CreateA2AOutboxEvent(ctx, outbox); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetA2AOutboxEvent(ctx, outbox.ID); err != nil {
		t.Fatal(err)
	}
	if claimed, err := replicaA.ClaimPendingA2AOutboxEvents(ctx, 1); err != nil || len(claimed) != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if got, err := replicaB.GetA2AOutboxEvent(ctx, outbox.ID); err != nil || got.AttemptCount != 1 {
		t.Fatalf("claimed outbox=%+v err=%v", got, err)
	}
	input := &domain.CanonicalFile{OrgID: org.ID, Filename: "input.jsonl", Purpose: "batch", Status: "uploaded", CreatedAt: time.Now()}
	if err := replicaA.CreateFile(ctx, input); err != nil {
		t.Fatal(err)
	}
	deleted := &domain.CanonicalFile{OrgID: org.ID, Filename: "delete.jsonl", Purpose: "batch", Status: "uploaded", CreatedAt: time.Now()}
	if err := replicaA.CreateFile(ctx, deleted); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetFile(ctx, org.ID, deleted.ID); err != nil {
		t.Fatal(err)
	}
	if err := replicaA.DeleteFile(ctx, org.ID, deleted.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetFile(ctx, org.ID, deleted.ID); err == nil || got != nil {
		t.Fatalf("deleted file remains visible=%+v err=%v", got, err)
	}
	batch := &domain.CanonicalBatch{OrgID: org.ID, InputFileID: input.ID, Endpoint: "/v1/chat/completions", Status: "validating", CompletionWindow: "24h", RequestCounts: domain.BatchCounts{Total: 1}}
	if err := replicaA.CreateBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.GetBatch(ctx, org.ID, batch.ID); err != nil {
		t.Fatal(err)
	}
	completedAt := time.Now().UTC()
	if err := replicaA.UpdateBatchStatus(ctx, batch.ID, "completed", "", domain.BatchCounts{Total: 1, Completed: 1}, &completedAt); err != nil {
		t.Fatal(err)
	}
	if got, err := replicaB.GetBatch(ctx, org.ID, batch.ID); err != nil || got.Status != "completed" || got.RequestCounts.Completed != 1 {
		t.Fatalf("completed batch=%+v err=%v", got, err)
	}
	poolB.Close()
	if _, err := replicaB.GetFile(ctx, org.ID, input.ID); err == nil {
		t.Error("closed PostgreSQL pool returned a file without an error")
	}
	if _, err := replicaB.ListMCPTools(ctx, mcpServer.ID); err == nil {
		t.Error("closed PostgreSQL pool returned MCP tools without an error")
	}
	if _, err := replicaB.ListUsers(ctx, org.ID); err == nil {
		t.Error("closed PostgreSQL pool returned users without an error")
	}
}
