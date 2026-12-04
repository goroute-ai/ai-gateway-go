package storage

import (
	"errors"
	"testing"
)

func TestProtocolStorageRequiresOrganization(t *testing.T) {
	ctx := t.Context()
	for name, repo := range map[string]Repository{
		"memory":   NewMemoryRepository(),
		"postgres": &PostgresRepository{},
	} {
		t.Run(name, func(t *testing.T) {
			for _, orgID := range []string{"", "   "} {
				_, mcpServers := repo.ListMCPServers(ctx, orgID)
				_, mcpServer := repo.GetMCPServerBySlug(ctx, orgID, "server")
				_, mcpToolsets := repo.ListMCPToolsets(ctx, orgID)
				_, mcpToolset := repo.GetMCPToolsetBySlug(ctx, orgID, "toolset")
				_, a2aAgents := repo.ListA2AAgents(ctx, orgID)
				_, a2aAgent := repo.GetA2AAgentBySlug(ctx, orgID, "agent")
				_, files := repo.ListFiles(ctx, orgID, "")
				_, file := repo.GetFile(ctx, orgID, "file")
				deleteFile := repo.DeleteFile(ctx, orgID, "file")
				_, batches := repo.ListBatches(ctx, orgID, 1)
				_, batch := repo.GetBatch(ctx, orgID, "batch")
				for method, err := range map[string]error{
					"ListMCPServers": mcpServers, "GetMCPServerBySlug": mcpServer,
					"ListMCPToolsets": mcpToolsets, "GetMCPToolsetBySlug": mcpToolset,
					"ListA2AAgents": a2aAgents, "GetA2AAgentBySlug": a2aAgent,
					"ListFiles": files, "GetFile": file, "DeleteFile": deleteFile,
					"ListBatches": batches, "GetBatch": batch,
				} {
					if !errors.Is(err, ErrOrgIDRequired) {
						t.Errorf("%s(%q) = %v, want %v", method, orgID, err, ErrOrgIDRequired)
					}
				}
			}
		})
	}
}
