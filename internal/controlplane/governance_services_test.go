package controlplane_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestOptionalStringSliceTriStateSemantics(t *testing.T) {
	type patch struct {
		Models controlplane.OptionalStringSlice `json:"models"`
	}

	var omitted patch
	if err := json.Unmarshal([]byte(`{}`), &omitted); err != nil {
		t.Fatalf("unmarshal omitted: %v", err)
	}
	if omitted.Models.Set {
		t.Fatalf("expected omitted field to have Set=false")
	}

	var inherit patch
	if err := json.Unmarshal([]byte(`{"models": null}`), &inherit); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if !inherit.Models.Set || inherit.Models.Value != nil {
		t.Fatalf("expected null field to have Set=true and Value=nil (Inherit), got Set=%v Value=%#v", inherit.Models.Set, inherit.Models.Value)
	}

	var denyAll patch
	if err := json.Unmarshal([]byte(`{"models": []}`), &denyAll); err != nil {
		t.Fatalf("unmarshal []: %v", err)
	}
	if !denyAll.Models.Set || denyAll.Models.Value == nil || len(denyAll.Models.Value) != 0 {
		t.Fatalf("expected [] field to have Set=true and non-nil empty slice (DenyAll), got Set=%v Value=%#v", denyAll.Models.Set, denyAll.Models.Value)
	}
}

func TestProjectServiceTriStateUpdateAndRoleGuards(t *testing.T) {
	mem := storage.NewMemoryRepository()
	ctx := context.Background()
	org := &domain.Organization{ID: "org-1", Name: "Org 1", Slug: "org-1", IsActive: true}
	if err := mem.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	team := &domain.Team{ID: "team-1", OrgID: org.ID, Name: "Team 1", IsActive: true}
	if err := mem.CreateTeam(ctx, team); err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}
	svc := controlplane.NewProjectService(controlplane.ProjectServiceDeps{
		Store:      mem,
		UserLookup: mem,
		PMRepo:     mem,
	})

	proj, err := svc.CreateProject(ctx, org.ID, team.ID, controlplane.CreateProjectInput{
		Name:              "Alpha",
		AllowedMCPServers: []string{"mcp-1"},
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	// Update allowed_mcp_servers to [] (DenyAll) and verify non-nil empty slice is preserved.
	var updIn controlplane.UpdateProjectInput
	if err := json.Unmarshal([]byte(`{"allowed_mcp_servers": []}`), &updIn); err != nil {
		t.Fatalf("unmarshal update: %v", err)
	}
	op := &domain.OperatorContext{Role: domain.OperatorRoleOrgAdmin, OrgID: org.ID}
	updated, err := svc.UpdateProject(ctx, op, proj, updIn)
	if err != nil {
		t.Fatalf("UpdateProject deny-all: %v", err)
	}
	if updated.AllowedMCPServers == nil || len(updated.AllowedMCPServers) != 0 {
		t.Fatalf("expected non-nil empty slice for DenyAll, got %#v", updated.AllowedMCPServers)
	}

	// Update allowed_mcp_servers to null (Inherit) and verify nil slice is restored.
	var inheritIn controlplane.UpdateProjectInput
	if err := json.Unmarshal([]byte(`{"allowed_mcp_servers": null}`), &inheritIn); err != nil {
		t.Fatalf("unmarshal inherit update: %v", err)
	}
	inherited, err := svc.UpdateProject(ctx, op, updated, inheritIn)
	if err != nil {
		t.Fatalf("UpdateProject inherit: %v", err)
	}
	if inherited.AllowedMCPServers != nil {
		t.Fatalf("expected nil slice for Inherit, got %#v", inherited.AllowedMCPServers)
	}

	// Team admin cannot reassign project outside their team.
	otherTeam := "team-other"
	teamAdminOp := &domain.OperatorContext{Role: domain.OperatorRoleTeamAdmin, OrgID: org.ID, TeamID: team.ID}
	_, err = svc.UpdateProject(ctx, teamAdminOp, inherited, controlplane.UpdateProjectInput{TeamID: &otherTeam})
	if err == nil {
		t.Fatal("expected forbidden error when team_admin reassigns project")
	}
	gwErr, ok := errors.AsType[*domain.GatewayError](err)
	if !ok || gwErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 GatewayError, got %#v", err)
	}
}
