package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// dynamicDeploymentID derives a deterministic primary key for auto-provisioned
// deployments so concurrent requests for the same provider/model converge onto a
// single row instead of creating duplicate `-auto` deployments.
func dynamicDeploymentID(orgID, alias, globalModelID, credentialID, deploymentName string) string {
	sum := sha256.Sum256([]byte(orgID + "\x00" + alias + "\x00" + globalModelID + "\x00" + credentialID + "\x00" + deploymentName))
	return hex.EncodeToString(sum[:])
}

// ProvisionDynamicModelDeployment atomically persists the shared catalogue
// entry (when supplied), the tenant model group, and the deployment for a
// dynamically resolved `provider/model` request. It is idempotent: concurrent
// callers for the same natural key converge onto one group and one deployment.
func (p *PostgresRepository) ProvisionDynamicModelDeployment(
	ctx context.Context,
	model *domain.GlobalModel,
	group *domain.ModelGroup,
	dep *domain.Deployment,
) (*domain.Deployment, error) {
	if p.pool == nil {
		return p.mem.ProvisionDynamicModelDeployment(ctx, model, group, dep)
	}
	if group == nil || dep == nil {
		return nil, errors.New("provisioning requires a model group and deployment")
	}
	if dep.DeploymentName == "" || dep.GlobalModelID == "" {
		return nil, errors.New("provisioning requires a deployment name and global model id")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin dynamic provisioning tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if model != nil {
		if err := upsertGlobalModelWith(ctx, tx, model); err != nil {
			return nil, fmt.Errorf("upsert global model %q: %w", model.ID, err)
		}
	}
	if err := upsertModelGroupWith(ctx, tx, group); err != nil {
		return nil, fmt.Errorf("upsert model group %q: %w", group.Alias, err)
	}

	dep.ModelGroupID = group.ID
	dep.ID = dynamicDeploymentID(group.OrgID, group.Alias, dep.GlobalModelID, dep.CredentialID, dep.DeploymentName)
	if dep.Status == "" {
		dep.Status = domain.DeploymentStatusActive
	}
	if dep.Weight <= 0 {
		dep.Weight = 100
	}
	resetPeriod := dep.BudgetResetPeriod
	if resetPeriod == "" {
		resetPeriod = string(domain.BudgetResetMonthly)
	}
	tags := dep.Tags
	if tags == nil {
		tags = []string{}
	}
	const insertQ = `
		INSERT INTO model_deployments (id, model_group_id, global_model_id, credential_id, deployment_name, region, weight, rpm_capacity, tpm_capacity, itpm_capacity, otpm_capacity, max_parallel_requests, timeout_ms, priority, status, tags, max_budget_micros, budget_reset_period)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		ON CONFLICT (id) DO NOTHING`
	if _, err := tx.Exec(ctx, insertQ,
		dep.ID, dep.ModelGroupID, dep.GlobalModelID, dep.CredentialID, dep.DeploymentName, dep.Region,
		dep.Weight, dep.RPMCapacity, dep.TPMCapacity, dep.ITPMCapacity, dep.OTPMCapacity, dep.MaxParallelRequests,
		dep.TimeoutMs, dep.Priority, string(dep.Status), tags, dep.MaxBudgetMicros, resetPeriod,
	); err != nil {
		return nil, fmt.Errorf("insert dynamic deployment %q: %w", dep.DeploymentName, err)
	}

	var stored domain.Deployment
	var status string
	row := tx.QueryRow(ctx, `SELECT `+deploymentSelectCols+` FROM model_deployments WHERE id = $1`, dep.ID)
	if err := row.Scan(
		&stored.ID, &stored.ModelGroupID, &stored.GlobalModelID, &stored.CredentialID, &stored.DeploymentName,
		&stored.Region, &stored.Weight, &stored.RPMCapacity, &stored.TPMCapacity, &stored.ITPMCapacity,
		&stored.OTPMCapacity, &stored.MaxParallelRequests, &stored.TimeoutMs, &stored.Priority, &status,
		&stored.Tags, &stored.MaxBudgetMicros, &stored.BudgetResetPeriod,
	); err != nil {
		return nil, fmt.Errorf("load dynamic deployment %q: %w", dep.DeploymentName, err)
	}
	if status == "" {
		stored.Status = domain.DeploymentStatusActive
	} else {
		stored.Status = domain.DeploymentStatus(status)
	}
	if stored.Tags == nil {
		stored.Tags = []string{}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit dynamic provisioning tx: %w", err)
	}

	_ = p.mem.CreateModelGroup(ctx, group)
	_ = p.mem.CreateDeployment(ctx, &stored)
	return &stored, nil
}

// ProvisionDynamicModelDeployment is the in-memory equivalent of the
// transactional Postgres implementation. A single mutex spans group and
// deployment creation so concurrent callers converge deterministically.
func (r *MemoryRepository) ProvisionDynamicModelDeployment(
	ctx context.Context,
	model *domain.GlobalModel,
	group *domain.ModelGroup,
	dep *domain.Deployment,
) (*domain.Deployment, error) {
	if group == nil || dep == nil {
		return nil, errors.New("provisioning requires a model group and deployment")
	}
	if dep.DeploymentName == "" || dep.GlobalModelID == "" {
		return nil, errors.New("provisioning requires a deployment name and global model id")
	}
	if model != nil {
		if err := r.UpsertGlobalModel(ctx, model); err != nil {
			return nil, err
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var target *domain.ModelGroup
	for _, mg := range r.groupsByID {
		if mg != nil && mg.OrgID == group.OrgID && mg.Alias == group.Alias {
			target = mg
			break
		}
	}
	if target == nil {
		if group.ID == "" {
			group.ID = uuid.NewString()
		}
		if group.RoutingStrategy == "" {
			group.RoutingStrategy = domain.StrategyWeightedShuffle
		}
		now := time.Now().UTC()
		group.CreatedAt = now
		group.UpdatedAt = now
		cp := cloneModelGroup(group)
		r.groupsByID[cp.ID] = cp
		target = cp
		r.routingRev.Add(1)
	}

	dep.ModelGroupID = target.ID
	dep.ID = dynamicDeploymentID(target.OrgID, target.Alias, dep.GlobalModelID, dep.CredentialID, dep.DeploymentName)
	if existing, ok := r.deployments[dep.ID]; ok {
		return cloneDeployment(existing), nil
	}
	if dep.Status == "" {
		dep.Status = domain.DeploymentStatusActive
	}
	if dep.Weight <= 0 {
		dep.Weight = 100
	}
	now := time.Now().UTC()
	dep.CreatedAt = now
	dep.UpdatedAt = now
	cp := cloneDeployment(dep)
	r.deployments[cp.ID] = cp
	r.routingRev.Add(1)
	return cloneDeployment(cp), nil
}
