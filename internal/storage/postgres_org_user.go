package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const orgSelectCols = `id, name, slug, max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, COALESCE(NULLIF(self_serve_budget_policy, ''), 'disabled'), soft_budget_micros, throttle_on_budget_exceeded, COALESCE(budget_fallbacks, '{}'::jsonb), spent_micros, budget_reset_period, budget_reset_at, rpm_limit, tpm_limit, max_concurrent_requests, batch_enqueued_token_limit, max_iterations, max_budget_per_session_micros, enforce_guaranteed_throughput, developer_self_serve_keys, COALESCE(key_expiry_alert_days, '{7,1}'), COALESCE(lifecycle_webhook_url, ''), is_active`

func scanOrganization(row rowScanner) (*domain.Organization, error) {
	var o domain.Organization
	var period, selfServePolicy string
	var rawFallbacks []byte
	var alertDays []int32
	if err := row.Scan(
		&o.ID, &o.Name, &o.Slug, &o.MaxBudgetMicros, &o.TempBudgetIncreaseMicros, &o.TempBudgetExpiresAt, &selfServePolicy, &o.SoftBudgetMicros, &o.ThrottleOnBudgetExceeded, &rawFallbacks, &o.SpentMicros, &period, &o.BudgetResetAt, &o.RPMLimit, &o.TPMLimit, &o.MaxConcurrentRequests, &o.BatchEnqueuedTokenLimit, &o.MaxIterations, &o.MaxBudgetPerSessionMicros, &o.EnforceGuaranteedThroughput, &o.DeveloperSelfServeKeys, &alertDays, &o.LifecycleWebhookURL, &o.IsActive,
	); err != nil {
		return nil, err
	}
	o.BudgetResetPeriod = domain.BudgetResetPeriod(period)
	o.SelfServeBudgetPolicy = domain.SelfServeBudgetPolicy(selfServePolicy)
	o.BudgetFallbacks = unmarshalBudgetFallbacks(rawFallbacks)
	o.KeyExpiryAlertDays = int32sToInts(alertDays)
	return &o, nil
}

func (p *PostgresRepository) CreateOrganization(ctx context.Context, org *domain.Organization) error {
	if org.ID == "" {
		org.ID = uuid.NewString()
	}
	if org.SelfServeBudgetPolicy == "" {
		org.SelfServeBudgetPolicy = domain.SelfServeBudgetDisabled
	} else {
		pol := domain.SelfServeBudgetPolicy(strings.ToLower(strings.TrimSpace(string(org.SelfServeBudgetPolicy))))
		if !pol.IsValid() {
			return fmt.Errorf("invalid self_serve_budget_policy %q", org.SelfServeBudgetPolicy)
		}
		org.SelfServeBudgetPolicy = pol
	}
	alertDays := org.KeyExpiryAlertDays
	if alertDays == nil {
		alertDays = []int{7, 1}
		org.KeyExpiryAlertDays = alertDays
	}
	org.BudgetResetPeriod, org.BudgetResetAt = resolveBudgetResetSchedule(org.BudgetResetPeriod, org.BudgetResetAt, time.Now().UTC())
	if p.pool == nil {
		return p.mem.CreateOrganization(ctx, org)
	}
	const q = `
		INSERT INTO organizations (id, name, slug, max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, self_serve_budget_policy, soft_budget_micros, throttle_on_budget_exceeded, budget_fallbacks, spent_micros, budget_reset_period, budget_reset_at, rpm_limit, tpm_limit, max_concurrent_requests, batch_enqueued_token_limit, max_iterations, max_budget_per_session_micros, enforce_guaranteed_throughput, developer_self_serve_keys, key_expiry_alert_days, lifecycle_webhook_url, is_active)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`
	if _, err := p.pool.Exec(ctx, q, org.ID, org.Name, org.Slug, org.MaxBudgetMicros, org.TempBudgetIncreaseMicros, org.TempBudgetExpiresAt, string(org.SelfServeBudgetPolicy), org.SoftBudgetMicros, org.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(org.BudgetFallbacks), org.SpentMicros, string(org.BudgetResetPeriod), org.BudgetResetAt, org.RPMLimit, org.TPMLimit, org.MaxConcurrentRequests, org.BatchEnqueuedTokenLimit, org.MaxIterations, org.MaxBudgetPerSessionMicros, org.EnforceGuaranteedThroughput, org.DeveloperSelfServeKeys, intsToInt32(alertDays), org.LifecycleWebhookURL, org.IsActive); err != nil {
		return mapUniqueViolation(err, fmt.Sprintf("organization slug %q", org.Slug))
	}
	return p.mem.CreateOrganization(ctx, org)
}

func (p *PostgresRepository) UpdateOrganization(ctx context.Context, org *domain.Organization) error {
	if org == nil || org.ID == "" {
		return fmt.Errorf("organization id is required")
	}
	if org.SelfServeBudgetPolicy == "" {
		org.SelfServeBudgetPolicy = domain.SelfServeBudgetDisabled
	} else {
		pol := domain.SelfServeBudgetPolicy(strings.ToLower(strings.TrimSpace(string(org.SelfServeBudgetPolicy))))
		if !pol.IsValid() {
			return fmt.Errorf("invalid self_serve_budget_policy %q", org.SelfServeBudgetPolicy)
		}
		org.SelfServeBudgetPolicy = pol
	}
	alertDays := org.KeyExpiryAlertDays
	if alertDays == nil {
		alertDays = []int{7, 1}
		org.KeyExpiryAlertDays = alertDays
	}
	org.BudgetResetPeriod, org.BudgetResetAt = resolveBudgetResetSchedule(org.BudgetResetPeriod, org.BudgetResetAt, time.Now().UTC())
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		const q = `
			UPDATE organizations SET
				name = $2,
				slug = COALESCE(NULLIF($3, ''), slug),
				max_budget_micros = $4,
				temp_budget_increase_micros = $5,
				temp_budget_expires_at = $6,
				self_serve_budget_policy = $7,
				soft_budget_micros = $8,
				throttle_on_budget_exceeded = $9,
				budget_fallbacks = $10,
				spent_micros = $11,
				budget_reset_period = $12,
				budget_reset_at = $13,
				rpm_limit = $14,
				tpm_limit = $15,
				max_concurrent_requests = $16,
				batch_enqueued_token_limit = $17,
				max_iterations = $18,
				max_budget_per_session_micros = $19,
				enforce_guaranteed_throughput = $20,
				developer_self_serve_keys = $21,
				key_expiry_alert_days = $22,
				lifecycle_webhook_url = $23,
				is_active = $24,
				updated_at = NOW()
			WHERE id = $1`
		tag, err := tx.Exec(ctx, q,
			org.ID, org.Name, org.Slug, org.MaxBudgetMicros, org.TempBudgetIncreaseMicros, org.TempBudgetExpiresAt,
			string(org.SelfServeBudgetPolicy), org.SoftBudgetMicros, org.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(org.BudgetFallbacks),
			org.SpentMicros, string(org.BudgetResetPeriod), org.BudgetResetAt, org.RPMLimit, org.TPMLimit,
			org.MaxConcurrentRequests, org.BatchEnqueuedTokenLimit, org.MaxIterations, org.MaxBudgetPerSessionMicros,
			org.EnforceGuaranteedThroughput, org.DeveloperSelfServeKeys, intsToInt32(alertDays), org.LifecycleWebhookURL, org.IsActive,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("organization %q %w", org.ID, ErrNotFound)
		}
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeOrg,
			EntityID:  org.ID,
			OrgID:     org.ID,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	if err := p.mem.UpdateOrganization(ctx, org); err != nil {
		if p.pool == nil {
			return err
		}
		_ = p.mem.CreateOrganization(ctx, org)
	}
	return nil
}

func (p *PostgresRepository) GetOrganization(ctx context.Context, id string) (*domain.Organization, error) {
	if p.pool == nil {
		return p.mem.GetOrganization(ctx, id)
	}
	const q = `SELECT ` + orgSelectCols + ` FROM organizations WHERE id = $1`
	o, err := scanOrganization(p.pool.QueryRow(ctx, q, id))
	if err != nil {
		return nil, fmt.Errorf("organization not found: %w", err)
	}
	_ = p.mem.CreateOrganization(ctx, o)
	return o, nil
}

func (p *PostgresRepository) ListOrganizations(ctx context.Context) ([]*domain.Organization, error) {
	if p.pool == nil {
		return p.mem.ListOrganizations(ctx)
	}
	const q = `SELECT ` + orgSelectCols + ` FROM organizations ORDER BY name ASC LIMIT 1001`
	rows, err := p.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Organization
	for rows.Next() {
		o, err := scanOrganization(rows)
		if err != nil {
			return nil, err
		}
		_ = p.mem.CreateOrganization(ctx, o)
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) SetOrgProviderSubscription(ctx context.Context, sub *domain.OrgProviderSubscription) error {
	const q = `
		INSERT INTO org_provider_subscriptions (org_id, provider, is_enabled, auto_enable_new, subscribed_at)
		VALUES ($1,$2,$3,$4,NOW())
		ON CONFLICT (org_id, provider) DO UPDATE SET is_enabled = EXCLUDED.is_enabled, auto_enable_new = EXCLUDED.auto_enable_new`
	if _, err := p.pool.Exec(ctx, q, sub.OrgID, string(sub.Provider), sub.IsEnabled, sub.AutoEnableNew); err != nil {
		return err
	}
	return p.mem.SetOrgProviderSubscription(ctx, sub)
}

func (p *PostgresRepository) GetOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error) {
	if p.pool == nil {
		return p.mem.GetOrgProviderSubscriptions(ctx, orgID)
	}
	value, err := p.coalesceLookup(ctx, "subscriptions:"+orgID, func(lookupCtx context.Context) (any, error) {
		p.subscriptionQueries.Add(1)
		const q = `SELECT org_id, provider, is_enabled, auto_enable_new, subscribed_at FROM org_provider_subscriptions WHERE org_id = $1`
		rows, queryErr := p.pool.Query(lookupCtx, q, orgID)
		if queryErr != nil {
			return nil, queryErr
		}
		defer rows.Close()
		var out []*domain.OrgProviderSubscription
		for rows.Next() {
			var s domain.OrgProviderSubscription
			var prov string
			if scanErr := rows.Scan(&s.OrgID, &prov, &s.IsEnabled, &s.AutoEnableNew, &s.SubscribedAt); scanErr != nil {
				return nil, scanErr
			}
			s.Provider = domain.ProviderType(prov)
			if p.mem != nil {
				_ = p.mem.SetOrgProviderSubscription(lookupCtx, &s)
			}
			out = append(out, &s)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			return nil, rowsErr
		}
		if len(out) == 0 {
			p.emptySubscriptionQueries.Add(1)
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	result, _ := value.([]*domain.OrgProviderSubscription)
	return result, nil
}

func (p *PostgresRepository) SetOrgModelPolicy(ctx context.Context, pol *domain.OrgModelPolicy) error {
	const q = `
		INSERT INTO org_model_policies (org_id, global_model_id, is_enabled, approved_by, approved_at)
		VALUES ($1,$2,$3,$4,NOW())
		ON CONFLICT (org_id, global_model_id) DO UPDATE SET is_enabled = EXCLUDED.is_enabled`
	if _, err := p.pool.Exec(ctx, q, pol.OrgID, pol.GlobalModelID, pol.IsEnabled, pol.ApprovedBy); err != nil {
		return err
	}
	return p.mem.SetOrgModelPolicy(ctx, pol)
}

func (p *PostgresRepository) GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error) {
	if p.pool == nil {
		return p.mem.GetOrgModelPolicies(ctx, orgID)
	}
	const q = `SELECT org_id, global_model_id, is_enabled, approved_by, approved_at FROM org_model_policies WHERE org_id = $1`
	rows, err := p.pool.Query(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.OrgModelPolicy
	for rows.Next() {
		var pol domain.OrgModelPolicy
		if err := rows.Scan(&pol.OrgID, &pol.GlobalModelID, &pol.IsEnabled, &pol.ApprovedBy, &pol.ApprovedAt); err != nil {
			return nil, err
		}
		_ = p.mem.SetOrgModelPolicy(ctx, &pol)
		out = append(out, &pol)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

const teamSelectCols = `id, org_id, name, max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, soft_budget_micros, throttle_on_budget_exceeded, COALESCE(budget_fallbacks, '{}'::jsonb), spent_micros, budget_reset_period, budget_reset_at, rpm_limit, tpm_limit, mcp_rpm_limit, max_concurrent_requests, batch_enqueued_token_limit, max_iterations, max_budget_per_session_micros, enforce_guaranteed_throughput, default_member_max_budget_micros, default_member_rpm_limit, default_member_tpm_limit, COALESCE(default_member_allowed_models, '{}'), COALESCE(team_member_permissions, '{}'), allowed_models, COALESCE(allowed_deployments, '{}'), allowed_mcp_servers, allowed_mcp_tools, allowed_mcp_toolsets, allowed_a2a_agents, allowed_client_apps, min_priority_rank, COALESCE(allowed_routing_tags, '{}'), is_active, created_at, updated_at`

func scanTeam(row rowScanner) (*domain.Team, error) {
	var t domain.Team
	var period string
	var rawFallbacks []byte
	if err := row.Scan(
		&t.ID, &t.OrgID, &t.Name, &t.MaxBudgetMicros, &t.TempBudgetIncreaseMicros, &t.TempBudgetExpiresAt, &t.SoftBudgetMicros, &t.ThrottleOnBudgetExceeded, &rawFallbacks, &t.SpentMicros, &period, &t.BudgetResetAt,
		&t.RPMLimit, &t.TPMLimit, &t.MCPRPMLimit, &t.MaxConcurrentRequests, &t.BatchEnqueuedTokenLimit, &t.MaxIterations, &t.MaxBudgetPerSessionMicros,
		&t.EnforceGuaranteedThroughput, &t.DefaultMemberMaxBudgetMicros, &t.DefaultMemberRPMLimit, &t.DefaultMemberTPMLimit, &t.DefaultMemberAllowedModels, &t.TeamMemberPermissions,
		&t.AllowedModels, &t.AllowedDeployments, &t.AllowedMCPServers, &t.AllowedMCPTools, &t.AllowedMCPToolsets, &t.AllowedA2AAgents, &t.AllowedClientApps,
		&t.MinPriorityRank, &t.AllowedRoutingTags,
		&t.IsActive, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return nil, err
	}
	t.BudgetResetPeriod = domain.BudgetResetPeriod(period)
	t.BudgetFallbacks = unmarshalBudgetFallbacks(rawFallbacks)
	return &t, nil
}

func (p *PostgresRepository) CreateTeam(ctx context.Context, team *domain.Team) error {
	if team.ID == "" {
		team.ID = uuid.NewString()
	}
	team.BudgetResetPeriod, team.BudgetResetAt = resolveBudgetResetSchedule(team.BudgetResetPeriod, team.BudgetResetAt, time.Now().UTC())
	allowedModels := team.AllowedModels
	if allowedModels == nil {
		allowedModels = []string{}
	}
	allowedDeployments := team.AllowedDeployments
	if allowedDeployments == nil {
		allowedDeployments = []string{}
	}
	defaultMemberAllowedModels := team.DefaultMemberAllowedModels
	if defaultMemberAllowedModels == nil {
		defaultMemberAllowedModels = []string{}
	}
	teamMemberPermissions := team.TeamMemberPermissions
	if teamMemberPermissions == nil {
		teamMemberPermissions = []string{}
	}
	allowedRoutingTags := team.AllowedRoutingTags
	if allowedRoutingTags == nil {
		allowedRoutingTags = []string{}
	}
	if p.pool == nil {
		return p.mem.CreateTeam(ctx, team)
	}
	const q = `
		INSERT INTO teams (
			id, org_id, name, max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, soft_budget_micros, throttle_on_budget_exceeded, budget_fallbacks, spent_micros, budget_reset_period, budget_reset_at,
			rpm_limit, tpm_limit, mcp_rpm_limit, max_concurrent_requests, batch_enqueued_token_limit, max_iterations, max_budget_per_session_micros,
			enforce_guaranteed_throughput, default_member_max_budget_micros, default_member_rpm_limit, default_member_tpm_limit, default_member_allowed_models, team_member_permissions,
			allowed_models, allowed_deployments, allowed_mcp_servers, allowed_mcp_tools, allowed_mcp_toolsets, allowed_a2a_agents, allowed_client_apps, min_priority_rank, allowed_routing_tags, is_active
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35)`
	if _, err := p.pool.Exec(ctx, q,
		team.ID, team.OrgID, team.Name, team.MaxBudgetMicros, team.TempBudgetIncreaseMicros, team.TempBudgetExpiresAt, team.SoftBudgetMicros, team.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(team.BudgetFallbacks), team.SpentMicros, string(team.BudgetResetPeriod), team.BudgetResetAt,
		team.RPMLimit, team.TPMLimit, team.MCPRPMLimit, team.MaxConcurrentRequests, team.BatchEnqueuedTokenLimit, team.MaxIterations, team.MaxBudgetPerSessionMicros,
		team.EnforceGuaranteedThroughput, team.DefaultMemberMaxBudgetMicros, team.DefaultMemberRPMLimit, team.DefaultMemberTPMLimit, defaultMemberAllowedModels, teamMemberPermissions,
		allowedModels, allowedDeployments, team.AllowedMCPServers, team.AllowedMCPTools, team.AllowedMCPToolsets, team.AllowedA2AAgents, team.AllowedClientApps, team.MinPriorityRank, allowedRoutingTags, team.IsActive,
	); err != nil {
		return err
	}
	return p.mem.CreateTeam(ctx, team)
}

func (p *PostgresRepository) UpdateTeam(ctx context.Context, team *domain.Team) error {
	if team == nil || team.ID == "" {
		return fmt.Errorf("team id is required")
	}
	team.BudgetResetPeriod, team.BudgetResetAt = resolveBudgetResetSchedule(team.BudgetResetPeriod, team.BudgetResetAt, time.Now().UTC())
	allowedModels := team.AllowedModels
	if allowedModels == nil {
		allowedModels = []string{}
	}
	allowedDeployments := team.AllowedDeployments
	if allowedDeployments == nil {
		allowedDeployments = []string{}
	}
	defaultMemberAllowedModels := team.DefaultMemberAllowedModels
	if defaultMemberAllowedModels == nil {
		defaultMemberAllowedModels = []string{}
	}
	teamMemberPermissions := team.TeamMemberPermissions
	if teamMemberPermissions == nil {
		teamMemberPermissions = []string{}
	}
	allowedRoutingTags := team.AllowedRoutingTags
	if allowedRoutingTags == nil {
		allowedRoutingTags = []string{}
	}
	const q = `
		UPDATE teams SET
			name = $2, max_budget_micros = $3, temp_budget_increase_micros = $4, temp_budget_expires_at = $5,
			soft_budget_micros = $6, throttle_on_budget_exceeded = $7, budget_fallbacks = $8,
			spent_micros = $9, budget_reset_period = $10, budget_reset_at = $11,
			rpm_limit = $12, tpm_limit = $13, mcp_rpm_limit = $14, max_concurrent_requests = $15, batch_enqueued_token_limit = $16,
			max_iterations = $17, max_budget_per_session_micros = $18,
			enforce_guaranteed_throughput = $19, default_member_max_budget_micros = $20, default_member_rpm_limit = $21, default_member_tpm_limit = $22, default_member_allowed_models = $23, team_member_permissions = $24,
			allowed_models = $25, allowed_deployments = $26, allowed_mcp_servers = $27, allowed_mcp_tools = $28, allowed_mcp_toolsets = $29, allowed_a2a_agents = $30, allowed_client_apps = $31, min_priority_rank = $32, allowed_routing_tags = $33, is_active = $34,
			updated_at = NOW()
		WHERE id = $1`
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var teamOrgID string
		err = tx.QueryRow(ctx, q+` RETURNING org_id`,
			team.ID, team.Name, team.MaxBudgetMicros, team.TempBudgetIncreaseMicros, team.TempBudgetExpiresAt,
			team.SoftBudgetMicros, team.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(team.BudgetFallbacks),
			team.SpentMicros, string(team.BudgetResetPeriod), team.BudgetResetAt,
			team.RPMLimit, team.TPMLimit, team.MCPRPMLimit, team.MaxConcurrentRequests, team.BatchEnqueuedTokenLimit,
			team.MaxIterations, team.MaxBudgetPerSessionMicros,
			team.EnforceGuaranteedThroughput, team.DefaultMemberMaxBudgetMicros, team.DefaultMemberRPMLimit, team.DefaultMemberTPMLimit, defaultMemberAllowedModels, teamMemberPermissions,
			allowedModels, allowedDeployments, team.AllowedMCPServers, team.AllowedMCPTools, team.AllowedMCPToolsets, team.AllowedA2AAgents, team.AllowedClientApps, team.MinPriorityRank, allowedRoutingTags, team.IsActive,
		).Scan(&teamOrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("team %q %w", team.ID, ErrNotFound)
			}
			return err
		}
		if team.OrgID == "" {
			team.OrgID = teamOrgID
		}
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeTeam,
			EntityID:  team.ID,
			OrgID:     teamOrgID,
			TeamID:    team.ID,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	if err := p.mem.UpdateTeam(ctx, team); err != nil {
		if p.pool == nil {
			return err
		}
		_ = p.mem.CreateTeam(ctx, team)
	}
	return nil
}

func (p *PostgresRepository) GetTeam(ctx context.Context, id string) (*domain.Team, error) {
	if p.pool == nil {
		return p.mem.GetTeam(ctx, id)
	}
	const q = `SELECT ` + teamSelectCols + ` FROM teams WHERE id = $1`
	t, err := scanTeam(p.pool.QueryRow(ctx, q, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("team %q %w", id, ErrNotFound)
		}
		return nil, err
	}
	cp := cloneTeam(t)
	_ = p.mem.CreateTeam(ctx, cp)
	return t, nil
}

func (p *PostgresRepository) GetTeamByName(ctx context.Context, orgID, name string) (*domain.Team, error) {
	orgID = strings.TrimSpace(orgID)
	name = strings.TrimSpace(name)
	if orgID == "" || name == "" {
		return nil, fmt.Errorf("team with org_id %q and name %q %w", orgID, name, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetTeamByName(ctx, orgID, name)
	}
	const q = `SELECT ` + teamSelectCols + ` FROM teams WHERE org_id = $1 AND name = $2 LIMIT 1`
	t, err := scanTeam(p.pool.QueryRow(ctx, q, orgID, name))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("team with org_id %q and name %q %w", orgID, name, ErrNotFound)
		}
		return nil, err
	}
	cp := cloneTeam(t)
	_ = p.mem.CreateTeam(ctx, cp)
	return t, nil
}

func (p *PostgresRepository) ListTeams(ctx context.Context, orgID string) ([]*domain.Team, error) {
	const q = `SELECT ` + teamSelectCols + ` FROM teams WHERE org_id = $1 ORDER BY created_at ASC LIMIT 1001`
	rows, err := p.pool.Query(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var teams []*domain.Team
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		teams = append(teams, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return teams, nil
}

func (p *PostgresRepository) DeleteTeam(ctx context.Context, id string) error {
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var orgID string
		err = tx.QueryRow(ctx, `DELETE FROM teams WHERE id = $1 RETURNING org_id`, id).Scan(&orgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("team %q %w", id, ErrNotFound)
			}
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				if hasPTU, checkErr := p.HasTeamPTUShares(ctx, id); checkErr == nil && hasPTU {
					return fmt.Errorf("team %q cannot be deleted while it holds active PTU shares: %w", id, ErrTeamHasActivePTUShares)
				}
			}
			return err
		}
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeTeam,
			EntityID:  id,
			OrgID:     orgID,
			TeamID:    id,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		_ = p.mem.DeleteTeam(ctx, id)
		return nil
	}
	return p.mem.DeleteTeam(ctx, id)
}

const teamMembershipSelectCols = `id, org_id, team_id, user_id, role, max_budget_micros, spent_micros, rpm_limit, tpm_limit, COALESCE(allowed_models, '{}'), created_at, updated_at`

func scanTeamMembership(row rowScanner) (*domain.TeamMembership, error) {
	var m domain.TeamMembership
	var role string
	if err := row.Scan(
		&m.ID, &m.OrgID, &m.TeamID, &m.UserID, &role,
		&m.MaxBudgetMicros, &m.SpentMicros, &m.RPMLimit, &m.TPMLimit,
		&m.AllowedModels, &m.CreatedAt, &m.UpdatedAt,
	); err != nil {
		return nil, err
	}
	m.Role = domain.Role(role)
	if m.AllowedModels == nil {
		m.AllowedModels = []string{}
	}
	return &m, nil
}

func (p *PostgresRepository) UpsertTeamMembership(ctx context.Context, m *domain.TeamMembership) error {
	if err := normalizeTeamMembership(m); err != nil {
		return err
	}
	if p.pool == nil {
		return p.mem.UpsertTeamMembership(ctx, m)
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		INSERT INTO team_memberships (
			id, org_id, team_id, user_id, role,
			max_budget_micros, spent_micros, rpm_limit, tpm_limit, allowed_models
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (team_id, user_id) DO UPDATE SET
			org_id = EXCLUDED.org_id,
			role = EXCLUDED.role,
			max_budget_micros = EXCLUDED.max_budget_micros,
			spent_micros = GREATEST(team_memberships.spent_micros, EXCLUDED.spent_micros),
			rpm_limit = EXCLUDED.rpm_limit,
			tpm_limit = EXCLUDED.tpm_limit,
			allowed_models = EXCLUDED.allowed_models,
			updated_at = NOW()
		RETURNING id, spent_micros, created_at, updated_at`
	if err := tx.QueryRow(ctx, q,
		m.ID, m.OrgID, m.TeamID, m.UserID, string(m.Role),
		m.MaxBudgetMicros, m.SpentMicros, m.RPMLimit, m.TPMLimit, m.AllowedModels,
	).Scan(&m.ID, &m.SpentMicros, &m.CreatedAt, &m.UpdatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("team membership conflict: %w", ErrConflict)
		}
		return err
	}
	if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
		EventType: InvalidationEventTypeUser,
		EntityID:  m.UserID,
		OrgID:     m.OrgID,
		TeamID:    m.TeamID,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = p.mem.UpsertTeamMembership(ctx, m)
	return nil
}

func (p *PostgresRepository) GetTeamMembership(ctx context.Context, teamID, userID string) (*domain.TeamMembership, error) {
	if p.pool == nil {
		return p.mem.GetTeamMembership(ctx, teamID, userID)
	}
	m, err := scanTeamMembership(p.pool.QueryRow(ctx,
		`SELECT `+teamMembershipSelectCols+` FROM team_memberships WHERE team_id = $1 AND user_id = $2`,
		strings.TrimSpace(teamID), strings.TrimSpace(userID),
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("team membership (%q, %q) %w", teamID, userID, ErrNotFound)
		}
		return nil, err
	}
	return m, nil
}

func (p *PostgresRepository) ListTeamMemberships(ctx context.Context, orgID, teamID, userID string) ([]*domain.TeamMembership, error) {
	if p.pool == nil {
		return p.mem.ListTeamMemberships(ctx, orgID, teamID, userID)
	}
	var conds []string
	var args []any
	addCond := func(col, val string) {
		if v := strings.TrimSpace(val); v != "" {
			args = append(args, v)
			conds = append(conds, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	addCond("org_id", orgID)
	addCond("team_id", teamID)
	addCond("user_id", userID)

	q := `SELECT ` + teamMembershipSelectCols + ` FROM team_memberships`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY created_at ASC, id ASC LIMIT 1001`

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.TeamMembership
	for rows.Next() {
		m, scanErr := scanTeamMembership(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) DeleteTeamMembership(ctx context.Context, teamID, userID string) error {
	if p.pool == nil {
		return p.mem.DeleteTeamMembership(ctx, teamID, userID)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID string
	err = tx.QueryRow(ctx,
		`DELETE FROM team_memberships WHERE team_id = $1 AND user_id = $2 RETURNING org_id`,
		strings.TrimSpace(teamID), strings.TrimSpace(userID),
	).Scan(&orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("team membership (%q, %q) %w", teamID, userID, ErrNotFound)
		}
		return err
	}
	if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
		EventType: InvalidationEventTypeUser,
		EntityID:  strings.TrimSpace(userID),
		OrgID:     orgID,
		TeamID:    strings.TrimSpace(teamID),
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = p.mem.DeleteTeamMembership(ctx, teamID, userID)
	return nil
}

func (p *PostgresRepository) BulkSyncTeamMemberships(ctx context.Context, orgID, teamID string, upserts []*domain.TeamMembership, removeUserIDs []string) ([]*domain.TeamMembership, int, error) {
	if p.pool == nil {
		return p.mem.BulkSyncTeamMemberships(ctx, orgID, teamID, upserts, removeUserIDs)
	}
	orgID = strings.TrimSpace(orgID)
	teamID = strings.TrimSpace(teamID)

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const upsertQ = `
		INSERT INTO team_memberships (
			id, org_id, team_id, user_id, role,
			max_budget_micros, spent_micros, rpm_limit, tpm_limit, allowed_models
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (team_id, user_id) DO UPDATE SET
			org_id = EXCLUDED.org_id,
			role = EXCLUDED.role,
			max_budget_micros = EXCLUDED.max_budget_micros,
			spent_micros = GREATEST(team_memberships.spent_micros, EXCLUDED.spent_micros),
			rpm_limit = EXCLUDED.rpm_limit,
			tpm_limit = EXCLUDED.tpm_limit,
			allowed_models = EXCLUDED.allowed_models,
			updated_at = NOW()
		RETURNING id, spent_micros, created_at, updated_at`

	results := make([]*domain.TeamMembership, 0, len(upserts))
	for _, entry := range upserts {
		if entry == nil {
			continue
		}
		cp := *entry
		cp.OrgID = orgID
		cp.TeamID = teamID
		if err := normalizeTeamMembership(&cp); err != nil {
			return nil, 0, err
		}
		if cp.ID == "" {
			cp.ID = uuid.NewString()
		}
		if err := tx.QueryRow(ctx, upsertQ,
			cp.ID, cp.OrgID, cp.TeamID, cp.UserID, string(cp.Role),
			cp.MaxBudgetMicros, cp.SpentMicros, cp.RPMLimit, cp.TPMLimit, cp.AllowedModels,
		).Scan(&cp.ID, &cp.SpentMicros, &cp.CreatedAt, &cp.UpdatedAt); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return nil, 0, fmt.Errorf("team membership conflict: %w", ErrConflict)
			}
			return nil, 0, err
		}
		results = append(results, &cp)
	}

	cleanedRemovals := make([]string, 0, len(removeUserIDs))
	for _, rawUID := range removeUserIDs {
		if uid := strings.TrimSpace(rawUID); uid != "" {
			cleanedRemovals = append(cleanedRemovals, uid)
		}
	}
	var removed int
	if len(cleanedRemovals) > 0 {
		tag, err := tx.Exec(ctx, `DELETE FROM team_memberships WHERE team_id = $1 AND user_id = ANY($2)`, teamID, cleanedRemovals)
		if err != nil {
			return nil, 0, err
		}
		removed = int(tag.RowsAffected())
	}

	if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
		EventType: InvalidationEventTypeTeam,
		EntityID:  teamID,
		OrgID:     orgID,
		TeamID:    teamID,
	}); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, 0, err
	}
	_, _, _ = p.mem.BulkSyncTeamMemberships(ctx, orgID, teamID, results, cleanedRemovals)
	return results, removed, nil
}

func (p *PostgresRepository) RotateKEKsTransactionally(ctx context.Context, rewrap func(batch KEKRotationBatch) (KEKRotationBatch, error)) (KEKRotationSummary, error) {
	if p.pool == nil {
		return p.mem.RotateKEKsTransactionally(ctx, rewrap)
	}
	var summary KEKRotationSummary
	if rewrap == nil {
		return summary, fmt.Errorf("rewrap callback is required")
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return summary, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	batch, err := loadKEKRotationBatchTx(ctx, tx)
	if err != nil {
		return summary, err
	}

	updated, err := rewrap(batch)
	if err != nil {
		return summary, err
	}

	summary, err = applyKEKRotationBatchTx(ctx, tx, updated)
	if err != nil {
		return summary, err
	}

	if err := tx.Commit(ctx); err != nil {
		return summary, err
	}
	p.syncKEKRotationToMem(ctx, updated)
	return summary, nil
}

func loadKEKRotationBatchTx(ctx context.Context, tx pgx.Tx) (KEKRotationBatch, error) {
	var batch KEKRotationBatch
	var err error

	if batch.Credentials, err = loadKEKCredentialsTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.MCPServers, err = loadKEKMCPServersTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.A2AAgents, err = loadKEKA2AAgentsTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.Guardrails, err = loadKEKGuardrailsTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.StagedVirtualKeys, err = loadKEKStagedVirtualKeysTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.OperatorSessions, err = loadKEKOperatorSessionsTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.MCPUserCreds, err = loadKEKMCPUserCredsTx(ctx, tx); err != nil {
		return batch, err
	}
	if batch.A2APushConfigs, err = loadKEKA2APushConfigsTx(ctx, tx); err != nil {
		return batch, err
	}
	return batch, nil
}

func loadKEKCredentialsTx(ctx context.Context, tx pgx.Tx) ([]*domain.ProviderCredential, error) {
	rows, err := tx.Query(ctx, `SELECT `+providerCredentialSelectCols+` FROM provider_credentials WHERE length(encrypted_dek) > 0 ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.ProviderCredential
	for rows.Next() {
		c, sErr := scanProviderCredential(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func loadKEKMCPServersTx(ctx context.Context, tx pgx.Tx) ([]*domain.MCPServer, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, org_id, name, slug, protocol_version, transport_type, endpoint_url,
		       config_version, auth_type, encrypted_auth_secret, encrypted_auth_dek,
		       static_headers, COALESCE(allowed_client_headers, '{}'), oauth2_endpoint, oauth2_client_id, oauth2_scopes,
		       pinned_tool_hash, rpm_limit, is_active, created_at, updated_at
		FROM mcp_servers
		WHERE encrypted_auth_dek <> '' OR (static_headers IS NOT NULL AND static_headers <> '{}'::jsonb)
		ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.MCPServer
	for rows.Next() {
		var s domain.MCPServer
		var headersJSON []byte
		if sErr := rows.Scan(
			&s.ID, &s.OrgID, &s.Name, &s.Slug, &s.ProtocolVersion, &s.TransportType, &s.EndpointURL,
			&s.ConfigVersion, &s.AuthType, &s.EncryptedAuthSecret, &s.EncryptedAuthDEK,
			&headersJSON, &s.AllowedClientHeaders, &s.OAuth2Endpoint, &s.OAuth2ClientID, &s.OAuth2Scopes,
			&s.PinnedToolHash, &s.RPMLimit, &s.IsActive, &s.CreatedAt, &s.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		if len(headersJSON) > 0 {
			_ = json.Unmarshal(headersJSON, &s.StaticHeaders)
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

func loadKEKA2AAgentsTx(ctx context.Context, tx pgx.Tx) ([]*domain.A2AAgent, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, org_id, name, slug, endpoint_url, agent_card_url, agent_card_json,
		       task_visibility_mode, auth_type, encrypted_auth_secret, encrypted_auth_dek,
		       max_task_iterations, max_task_budget_micros, is_active, is_killed,
		       created_at, updated_at
		FROM a2a_agents WHERE encrypted_auth_dek <> '' ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.A2AAgent
	for rows.Next() {
		var a domain.A2AAgent
		if sErr := rows.Scan(
			&a.ID, &a.OrgID, &a.Name, &a.Slug, &a.EndpointURL, &a.AgentCardURL, &a.AgentCardJSON,
			&a.TaskVisibilityMode, &a.AuthType, &a.EncryptedAuthSecret, &a.EncryptedAuthDEK,
			&a.MaxTaskIterations, &a.MaxTaskBudgetMicros, &a.IsActive, &a.IsKilled,
			&a.CreatedAt, &a.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

func loadKEKGuardrailsTx(ctx context.Context, tx pgx.Tx) ([]*domain.GuardrailDefinition, error) {
	rows, err := tx.Query(ctx, `SELECT `+guardrailDefinitionSelectCols+` FROM guardrail_definitions WHERE encrypted_dek <> '' ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.GuardrailDefinition
	for rows.Next() {
		gd, sErr := scanGuardrailDefinition(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, gd)
	}
	return out, rows.Err()
}

func loadKEKStagedVirtualKeysTx(ctx context.Context, tx pgx.Tx) ([]*domain.VirtualKey, error) {
	rows, err := tx.Query(ctx, `SELECT `+virtualKeySelectCols+` FROM virtual_keys WHERE COALESCE(staged_key_dek, '') <> '' ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.VirtualKey
	for rows.Next() {
		vk, sErr := scanVirtualKey(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, vk)
	}
	return out, rows.Err()
}

func loadKEKOperatorSessionsTx(ctx context.Context, tx pgx.Tx) ([]*domain.OperatorSession, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, user_id, org_id, role, provider_id, csrf_token,
		       encrypted_id_token, encrypted_id_token_dek, expires_at, revoked_at, created_at
		FROM operator_sessions
		WHERE COALESCE(encrypted_id_token_dek, '') <> ''
		ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.OperatorSession
	for rows.Next() {
		var sess domain.OperatorSession
		if sErr := rows.Scan(
			&sess.ID, &sess.UserID, &sess.OrgID, &sess.Role, &sess.ProviderID, &sess.CSRFToken,
			&sess.EncryptedIDToken, &sess.EncryptedIDTokenDEK, &sess.ExpiresAt, &sess.RevokedAt, &sess.CreatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, &sess)
	}
	return out, rows.Err()
}

func loadKEKMCPUserCredsTx(ctx context.Context, tx pgx.Tx) ([]*domain.MCPUserCredential, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, server_id, user_id, org_id, encrypted_token, encrypted_dek, created_at, updated_at
		FROM mcp_user_credentials
		WHERE COALESCE(encrypted_dek, '') <> ''
		ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.MCPUserCredential
	for rows.Next() {
		var c domain.MCPUserCredential
		if sErr := rows.Scan(
			&c.ID, &c.ServerID, &c.UserID, &c.OrgID, &c.EncryptedToken, &c.EncryptedDEK, &c.CreatedAt, &c.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func loadKEKA2APushConfigsTx(ctx context.Context, tx pgx.Tx) ([]*domain.A2APushNotificationConfig, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, task_id, target_url, auth_token, created_at
		FROM a2a_push_notification_configs
		WHERE COALESCE(auth_token, '') LIKE 'vault:%'
		ORDER BY id ASC FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.A2APushNotificationConfig
	for rows.Next() {
		var cfg domain.A2APushNotificationConfig
		if sErr := rows.Scan(&cfg.ID, &cfg.TaskID, &cfg.TargetURL, &cfg.AuthToken, &cfg.CreatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, &cfg)
	}
	return out, rows.Err()
}

func applyKEKRotationBatchTx(ctx context.Context, tx pgx.Tx, updated KEKRotationBatch) (KEKRotationSummary, error) {
	var summary KEKRotationSummary
	var err error

	if summary.CredentialsRewrapped, err = updateKEKCredentialsTx(ctx, tx, updated.Credentials); err != nil {
		return summary, err
	}
	if summary.MCPServersRewrapped, err = updateKEKMCPServersTx(ctx, tx, updated.MCPServers); err != nil {
		return summary, err
	}
	if summary.A2AAgentsRewrapped, err = updateKEKStringEnvelopeTx(ctx, tx, `UPDATE a2a_agents SET encrypted_auth_secret = $2, encrypted_auth_dek = $3, updated_at = NOW() WHERE id = $1`, updated.A2AAgents, func(a *domain.A2AAgent) (string, string, string) {
		if a == nil {
			return "", "", ""
		}
		return a.ID, a.EncryptedAuthSecret, a.EncryptedAuthDEK
	}); err != nil {
		return summary, err
	}
	if summary.GuardrailsRewrapped, err = updateKEKStringEnvelopeTx(ctx, tx, `UPDATE guardrail_definitions SET encrypted_secrets = $2, encrypted_dek = $3, updated_at = NOW() WHERE id = $1`, updated.Guardrails, func(g *domain.GuardrailDefinition) (string, string, string) {
		if g == nil {
			return "", "", ""
		}
		return g.ID, g.EncryptedSecrets, g.EncryptedDEK
	}); err != nil {
		return summary, err
	}
	if err := applyKEKRotationSessionsAndStateTx(ctx, tx, updated, &summary); err != nil {
		return summary, err
	}
	return summary, nil
}

func updateKEKMCPServersTx(ctx context.Context, tx pgx.Tx, servers []*domain.MCPServer) (int, error) {
	const q = `
		UPDATE mcp_servers
		SET encrypted_auth_secret = $2,
		    encrypted_auth_dek = $3,
		    static_headers = $4,
		    config_version = config_version + 1,
		    updated_at = NOW()
		WHERE id = $1`
	count := 0
	for _, s := range servers {
		if s == nil || strings.TrimSpace(s.ID) == "" {
			continue
		}
		headersJSON, err := json.Marshal(s.StaticHeaders)
		if err != nil {
			return count, fmt.Errorf("marshal rotated mcp static_headers for %s: %w", s.ID, err)
		}
		if _, err := tx.Exec(ctx, q, s.ID, s.EncryptedAuthSecret, s.EncryptedAuthDEK, headersJSON); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func applyKEKRotationSessionsAndStateTx(ctx context.Context, tx pgx.Tx, updated KEKRotationBatch, summary *KEKRotationSummary) error {
	var err error
	if summary.StagedVirtualKeysRewrapped, err = updateKEKStringEnvelopeTx(ctx, tx, `UPDATE virtual_keys SET staged_encrypted_raw_key = $2, staged_key_dek = $3, updated_at = NOW() WHERE id = $1`, updated.StagedVirtualKeys, func(vk *domain.VirtualKey) (string, string, string) {
		if vk == nil {
			return "", "", ""
		}
		return vk.ID, vk.StagedEncryptedRawKey, vk.StagedKeyDEK
	}); err != nil {
		return err
	}
	if summary.OperatorSessionsRewrapped, err = updateKEKStringEnvelopeTx(ctx, tx, `UPDATE operator_sessions SET encrypted_id_token = $2, encrypted_id_token_dek = $3 WHERE id = $1`, updated.OperatorSessions, func(s *domain.OperatorSession) (string, string, string) {
		if s == nil {
			return "", "", ""
		}
		return s.ID, s.EncryptedIDToken, s.EncryptedIDTokenDEK
	}); err != nil {
		return err
	}
	if summary.MCPUserCredsRewrapped, err = updateKEKStringEnvelopeTx(ctx, tx, `UPDATE mcp_user_credentials SET encrypted_token = $2, encrypted_dek = $3, updated_at = NOW() WHERE id = $1`, updated.MCPUserCreds, func(c *domain.MCPUserCredential) (string, string, string) {
		if c == nil {
			return "", "", ""
		}
		return c.ID, c.EncryptedToken, c.EncryptedDEK
	}); err != nil {
		return err
	}
	if summary.A2APushConfigsRewrapped, err = updateKEKStringDEKsTx(ctx, tx, `UPDATE a2a_push_notification_configs SET auth_token = $2 WHERE id = $1`, updated.A2APushConfigs, func(c *domain.A2APushNotificationConfig) (string, string) {
		if c == nil {
			return "", ""
		}
		return c.ID, c.AuthToken
	}); err != nil {
		return err
	}

	if fp := strings.TrimSpace(updated.ActiveFingerprint); fp != "" {
		rotatedBy := strings.TrimSpace(updated.RotatedBy)
		if rotatedBy == "" {
			rotatedBy = defaultKEKRotatedBy
		}
		var st domain.KEKState
		if err := tx.QueryRow(ctx, `
			INSERT INTO kek_state (id, active_fingerprint, version, rotated_at, rotated_by)
			VALUES (1, $1, 1, NOW(), $2)
			ON CONFLICT (id) DO UPDATE SET
				active_fingerprint = EXCLUDED.active_fingerprint,
				version = kek_state.version + 1,
				rotated_at = NOW(),
				rotated_by = EXCLUDED.rotated_by
			RETURNING active_fingerprint, version, rotated_at, rotated_by`,
			fp, rotatedBy,
		).Scan(&st.ActiveFingerprint, &st.Version, &st.RotatedAt, &st.RotatedBy); err != nil {
			return fmt.Errorf("upsert kek_state in rotation tx: %w", err)
		}
		summary.KEKState = &st
	}
	return nil
}

func updateKEKCredentialsTx(ctx context.Context, tx pgx.Tx, creds []*domain.ProviderCredential) (int, error) {
	count := 0
	for _, c := range creds {
		if c == nil || c.ID == "" {
			continue
		}
		kv := c.KeyVersion
		if kv <= 0 {
			kv = 1
		}
		if _, err := tx.Exec(ctx, `
			UPDATE provider_credentials
			SET encrypted_api_key = $2, data_nonce = $3, encrypted_dek = $4, dek_nonce = $5, key_version = $6, last_rotated_at = $7, updated_at = NOW()
			WHERE id = $1`,
			c.ID, c.EncryptedAPIKey, c.DataNonce, c.EncryptedDEK, c.DEKNonce, kv, c.LastRotatedAt,
		); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func updateKEKStringEnvelopeTx[T any](ctx context.Context, tx pgx.Tx, query string, items []T, extract func(T) (string, string, string)) (int, error) {
	count := 0
	for _, item := range items {
		id, cipherVal, dekVal := extract(item)
		if id == "" {
			continue
		}
		if _, err := tx.Exec(ctx, query, id, cipherVal, dekVal); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func updateKEKStringDEKsTx[T any](ctx context.Context, tx pgx.Tx, query string, items []T, extract func(T) (string, string)) (int, error) {
	count := 0
	for _, item := range items {
		id, val := extract(item)
		if id == "" {
			continue
		}
		if _, err := tx.Exec(ctx, query, id, val); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func (p *PostgresRepository) syncKEKRotationToMem(ctx context.Context, updated KEKRotationBatch) {
	if p.mem == nil {
		return
	}
	p.syncKEKCoreResourcesToMem(ctx, updated)
	p.syncKEKSessionsAndStateToMem(ctx, updated)
}

func (p *PostgresRepository) syncKEKCoreResourcesToMem(ctx context.Context, updated KEKRotationBatch) {
	for _, vk := range updated.StagedVirtualKeys {
		if vk != nil {
			_ = p.mem.UpdateVirtualKey(ctx, vk)
		}
	}
	for _, c := range updated.Credentials {
		if c != nil {
			if err := p.mem.UpdateProviderCredential(ctx, c); err != nil {
				_ = p.mem.CreateProviderCredential(ctx, c)
			}
		}
	}
	for _, s := range updated.MCPServers {
		if s != nil {
			if err := p.mem.UpdateMCPServer(ctx, s); err != nil {
				_ = p.mem.CreateMCPServer(ctx, s)
			}
		}
	}
	for _, a := range updated.A2AAgents {
		if a != nil {
			if err := p.mem.UpdateA2AAgent(ctx, a); err != nil {
				_ = p.mem.CreateA2AAgent(ctx, a)
			}
		}
	}
	for _, g := range updated.Guardrails {
		if g != nil {
			if err := p.mem.UpdateGuardrailDefinition(ctx, g); err != nil {
				_ = p.mem.CreateGuardrailDefinition(ctx, g)
			}
		}
	}
}

func (p *PostgresRepository) syncKEKSessionsAndStateToMem(ctx context.Context, updated KEKRotationBatch) {
	p.mem.mu.Lock()
	for _, sess := range updated.OperatorSessions {
		if sess != nil && sess.ID != "" {
			if existing, ok := p.mem.operatorSessions[sess.ID]; ok {
				cp := cloneOperatorSession(existing)
				cp.EncryptedIDToken = sess.EncryptedIDToken
				cp.EncryptedIDTokenDEK = sess.EncryptedIDTokenDEK
				p.mem.operatorSessions[sess.ID] = cp
			}
		}
	}
	p.mem.mu.Unlock()
	for _, c := range updated.MCPUserCreds {
		if c != nil {
			_ = p.mem.SetMCPUserCredential(ctx, c)
		}
	}
	for _, cfg := range updated.A2APushConfigs {
		if cfg != nil {
			_ = p.mem.SetA2APushNotificationConfig(ctx, cfg)
		}
	}
	if fp := strings.TrimSpace(updated.ActiveFingerprint); fp != "" {
		_, _ = p.mem.UpsertKEKState(ctx, fp, updated.RotatedBy)
	}
}

const projectSelectCols = `id, org_id, team_id, name, description, max_budget_micros, spent_micros, rpm_limit, tpm_limit, COALESCE(allowed_models, '{}'), COALESCE(allowed_deployments, '{}'), COALESCE(allowed_routing_tags, '{}'), allowed_mcp_servers, allowed_mcp_tools, allowed_mcp_toolsets, allowed_a2a_agents, enforce_project_model_quota, is_active, created_at, updated_at`

func scanProject(row rowScanner) (*domain.Project, error) {
	var pr domain.Project
	if err := row.Scan(
		&pr.ID, &pr.OrgID, &pr.TeamID, &pr.Name, &pr.Description,
		&pr.MaxBudgetMicros, &pr.SpentMicros, &pr.RPMLimit, &pr.TPMLimit,
		&pr.AllowedModels, &pr.AllowedDeployments, &pr.AllowedRoutingTags,
		&pr.AllowedMCPServers, &pr.AllowedMCPTools, &pr.AllowedMCPToolsets, &pr.AllowedA2AAgents,
		&pr.EnforceProjectModelQuota, &pr.IsActive,
		&pr.CreatedAt, &pr.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if pr.AllowedModels == nil {
		pr.AllowedModels = []string{}
	}
	if pr.AllowedDeployments == nil {
		pr.AllowedDeployments = []string{}
	}
	if pr.AllowedRoutingTags == nil {
		pr.AllowedRoutingTags = []string{}
	}
	return &pr, nil
}

func (p *PostgresRepository) CreateProject(ctx context.Context, pr *domain.Project) error {
	if err := normalizeProject(pr); err != nil {
		return err
	}
	if p.pool == nil {
		return p.mem.CreateProject(ctx, pr)
	}
	if pr.ID == "" {
		pr.ID = uuid.NewString()
	}
	const q = `
		INSERT INTO projects (
			id, org_id, team_id, name, description,
			max_budget_micros, spent_micros, rpm_limit, tpm_limit,
			allowed_models, allowed_deployments, allowed_routing_tags,
			allowed_mcp_servers, allowed_mcp_tools, allowed_mcp_toolsets, allowed_a2a_agents,
			enforce_project_model_quota, is_active
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		RETURNING created_at, updated_at`
	if err := p.pool.QueryRow(ctx, q,
		pr.ID, pr.OrgID, pr.TeamID, pr.Name, pr.Description,
		pr.MaxBudgetMicros, pr.SpentMicros, pr.RPMLimit, pr.TPMLimit,
		pr.AllowedModels, pr.AllowedDeployments, pr.AllowedRoutingTags,
		pr.AllowedMCPServers, pr.AllowedMCPTools, pr.AllowedMCPToolsets, pr.AllowedA2AAgents,
		pr.EnforceProjectModelQuota, pr.IsActive,
	).Scan(&pr.CreatedAt, &pr.UpdatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("project already exists: %w", ErrConflict)
		}
		return err
	}
	_ = p.mem.CreateProject(ctx, pr)
	return nil
}

func (p *PostgresRepository) GetProject(ctx context.Context, id string) (*domain.Project, error) {
	if p.pool == nil {
		return p.mem.GetProject(ctx, id)
	}
	pr, err := scanProject(p.pool.QueryRow(ctx,
		`SELECT `+projectSelectCols+` FROM projects WHERE id = $1`,
		strings.TrimSpace(id),
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("project %q %w", id, ErrNotFound)
		}
		return nil, err
	}
	return pr, nil
}

func (p *PostgresRepository) ListProjects(ctx context.Context, orgID, teamID string) ([]*domain.Project, error) {
	if p.pool == nil {
		return p.mem.ListProjects(ctx, orgID, teamID)
	}
	var conds []string
	var args []any
	addCond := func(col, val string) {
		if v := strings.TrimSpace(val); v != "" {
			args = append(args, v)
			conds = append(conds, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	addCond("org_id", orgID)
	addCond("team_id", teamID)

	q := `SELECT ` + projectSelectCols + ` FROM projects`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY created_at ASC, id ASC LIMIT 1001`

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.Project
	for rows.Next() {
		pr, scanErr := scanProject(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, pr)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) UpdateProject(ctx context.Context, pr *domain.Project) error {
	if err := normalizeProject(pr); err != nil {
		return err
	}
	if pr.ID == "" {
		return fmt.Errorf("project id is required")
	}
	if p.pool == nil {
		return p.mem.UpdateProject(ctx, pr)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		UPDATE projects SET
			team_id = $2,
			name = $3,
			description = $4,
			max_budget_micros = $5,
			spent_micros = $6,
			rpm_limit = $7,
			tpm_limit = $8,
			allowed_models = $9,
			allowed_deployments = $10,
			allowed_routing_tags = $11,
			allowed_mcp_servers = $12,
			allowed_mcp_tools = $13,
			allowed_mcp_toolsets = $14,
			allowed_a2a_agents = $15,
			enforce_project_model_quota = $16,
			is_active = $17,
			updated_at = NOW()
		WHERE id = $1
		RETURNING org_id, created_at, updated_at`
	var orgID string
	if err := tx.QueryRow(ctx, q,
		pr.ID, pr.TeamID, pr.Name, pr.Description,
		pr.MaxBudgetMicros, pr.SpentMicros, pr.RPMLimit, pr.TPMLimit,
		pr.AllowedModels, pr.AllowedDeployments, pr.AllowedRoutingTags,
		pr.AllowedMCPServers, pr.AllowedMCPTools, pr.AllowedMCPToolsets, pr.AllowedA2AAgents,
		pr.EnforceProjectModelQuota, pr.IsActive,
	).Scan(&orgID, &pr.CreatedAt, &pr.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("project %q %w", pr.ID, ErrNotFound)
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("project conflict: %w", ErrConflict)
		}
		return err
	}
	ev := AuthInvalidationRecord{EventType: InvalidationEventTypeOrg, EntityID: orgID, OrgID: orgID}
	if strings.TrimSpace(pr.TeamID) != "" {
		ev = AuthInvalidationRecord{EventType: InvalidationEventTypeTeam, EntityID: pr.TeamID, OrgID: orgID, TeamID: pr.TeamID}
	}
	if _, err := appendAuthInvalidationEventTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if err := p.mem.UpdateProject(ctx, pr); err != nil {
		_ = p.mem.CreateProject(ctx, pr)
	}
	return nil
}

func (p *PostgresRepository) DeleteProject(ctx context.Context, id string) error {
	if p.pool == nil {
		return p.mem.DeleteProject(ctx, id)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID, teamID string
	err = tx.QueryRow(ctx, `DELETE FROM projects WHERE id = $1 RETURNING org_id, COALESCE(team_id, '')`, strings.TrimSpace(id)).Scan(&orgID, &teamID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("project %q %w", id, ErrNotFound)
		}
		return err
	}
	ev := AuthInvalidationRecord{EventType: InvalidationEventTypeOrg, EntityID: orgID, OrgID: orgID}
	if strings.TrimSpace(teamID) != "" {
		ev = AuthInvalidationRecord{EventType: InvalidationEventTypeTeam, EntityID: teamID, OrgID: orgID, TeamID: teamID}
	}
	if _, err := appendAuthInvalidationEventTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = p.mem.DeleteProject(ctx, id)
	return nil
}

const userSelectCols = `id, org_id, COALESCE(team_id, ''), email, name, role, COALESCE(oidc_subject, ''), oidc_issuer, COALESCE(scim_external_id, ''), scim_active, max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, soft_budget_micros, throttle_on_budget_exceeded, COALESCE(budget_fallbacks, '{}'::jsonb), spent_micros, budget_reset_period, budget_reset_at, rpm_limit, tpm_limit, max_concurrent_requests, batch_enqueued_token_limit, is_active, created_at, updated_at`

func scanUser(row rowScanner) (*domain.User, error) {
	var u domain.User
	var role, period string
	var rawFallbacks []byte
	if err := row.Scan(
		&u.ID, &u.OrgID, &u.TeamID, &u.Email, &u.Name, &role, &u.OIDCSubject, &u.OIDCIssuer, &u.SCIMExternalID, &u.SCIMActive,
		&u.MaxBudgetMicros, &u.TempBudgetIncreaseMicros, &u.TempBudgetExpiresAt, &u.SoftBudgetMicros, &u.ThrottleOnBudgetExceeded, &rawFallbacks, &u.SpentMicros, &period, &u.BudgetResetAt,
		&u.RPMLimit, &u.TPMLimit, &u.MaxConcurrentRequests, &u.BatchEnqueuedTokenLimit, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		return nil, err
	}
	u.Role = domain.Role(role)
	u.BudgetResetPeriod = domain.BudgetResetPeriod(period)
	u.BudgetFallbacks = unmarshalBudgetFallbacks(rawFallbacks)
	return &u, nil
}

func (p *PostgresRepository) CreateUser(ctx context.Context, user *domain.User) error {
	if user.ID == "" {
		user.ID = uuid.NewString()
	}
	if user.IsActive && strings.TrimSpace(user.SCIMExternalID) == "" {
		user.SCIMActive = true
	}
	user.BudgetResetPeriod, user.BudgetResetAt = resolveBudgetResetSchedule(user.BudgetResetPeriod, user.BudgetResetAt, time.Now().UTC())
	if p.pool == nil {
		return p.mem.CreateUser(ctx, user)
	}
	const q = `
		INSERT INTO users (
			id, org_id, team_id, email, name, role, oidc_subject, oidc_issuer, scim_external_id, scim_active,
			max_budget_micros, temp_budget_increase_micros, temp_budget_expires_at, soft_budget_micros, throttle_on_budget_exceeded, budget_fallbacks, spent_micros, budget_reset_period, budget_reset_at,
			rpm_limit, tpm_limit, max_concurrent_requests, batch_enqueued_token_limit, is_active
		) VALUES ($1,$2,NULLIF($3,''),$4,$5,$6,NULLIF($7,''),$8,NULLIF($9,''),$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`
	if _, err := p.pool.Exec(ctx, q,
		user.ID, user.OrgID, user.TeamID, user.Email, user.Name, string(user.Role), user.OIDCSubject, user.OIDCIssuer, user.SCIMExternalID, user.SCIMActive,
		user.MaxBudgetMicros, user.TempBudgetIncreaseMicros, user.TempBudgetExpiresAt, user.SoftBudgetMicros, user.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(user.BudgetFallbacks), user.SpentMicros, string(user.BudgetResetPeriod), user.BudgetResetAt,
		user.RPMLimit, user.TPMLimit, user.MaxConcurrentRequests, user.BatchEnqueuedTokenLimit, user.IsActive,
	); err != nil {
		return mapUniqueViolation(err, "user")
	}
	_ = p.mem.CreateUser(ctx, user)
	return nil
}

func (p *PostgresRepository) UpdateUser(ctx context.Context, user *domain.User) error {
	if user == nil || user.ID == "" {
		return fmt.Errorf("user id is required")
	}
	user.BudgetResetPeriod, user.BudgetResetAt = resolveBudgetResetSchedule(user.BudgetResetPeriod, user.BudgetResetAt, time.Now().UTC())
	const q = `
		UPDATE users SET
			team_id = NULLIF($2,''), email = $3, name = $4, role = $5, oidc_subject = NULLIF($6,''), oidc_issuer = $7,
			scim_external_id = NULLIF($8,''), scim_active = $9,
			max_budget_micros = $10, temp_budget_increase_micros = $11, temp_budget_expires_at = $12,
			soft_budget_micros = $13, throttle_on_budget_exceeded = $14, budget_fallbacks = $15,
			spent_micros = $16, budget_reset_period = $17, budget_reset_at = $18,
			rpm_limit = $19, tpm_limit = $20, max_concurrent_requests = $21, batch_enqueued_token_limit = $22, is_active = $23,
			updated_at = NOW()
		WHERE id = $1`
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var userOrgID, userTeamID string
		err = tx.QueryRow(ctx, q+` RETURNING org_id, COALESCE(team_id, '')`,
			user.ID, user.TeamID, user.Email, user.Name, string(user.Role), user.OIDCSubject, user.OIDCIssuer,
			user.SCIMExternalID, user.SCIMActive,
			user.MaxBudgetMicros, user.TempBudgetIncreaseMicros, user.TempBudgetExpiresAt,
			user.SoftBudgetMicros, user.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(user.BudgetFallbacks),
			user.SpentMicros, string(user.BudgetResetPeriod), user.BudgetResetAt,
			user.RPMLimit, user.TPMLimit, user.MaxConcurrentRequests, user.BatchEnqueuedTokenLimit, user.IsActive,
		).Scan(&userOrgID, &userTeamID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("user %q %w", user.ID, ErrNotFound)
			}
			return mapUniqueViolation(err, "user")
		}
		if user.OrgID == "" {
			user.OrgID = userOrgID
		}
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeUser,
			EntityID:  user.ID,
			OrgID:     userOrgID,
			TeamID:    userTeamID,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	if err := p.mem.UpdateUser(ctx, user); err != nil {
		if p.pool == nil {
			return err
		}
		_ = p.mem.CreateUser(ctx, user)
	}
	return nil
}

func (p *PostgresRepository) GetUser(ctx context.Context, id string) (*domain.User, error) {
	if p.pool == nil {
		return p.mem.GetUser(ctx, id)
	}
	u, err := scanUser(p.pool.QueryRow(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user %q %w", id, ErrNotFound)
		}
		return nil, err
	}
	return u, nil
}

func (p *PostgresRepository) GetUserByOIDCSubject(ctx context.Context, subject string) (*domain.User, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return nil, fmt.Errorf("user with oidc_subject %q %w", subject, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetUserByOIDCSubject(ctx, subject)
	}
	rows, err := p.pool.Query(ctx, `SELECT `+userSelectCols+` FROM users WHERE oidc_subject = $1 LIMIT 2`, subject)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*domain.User, error) { return scanUser(row) })
	if err != nil {
		return nil, err
	}
	switch len(users) {
	case 0:
		return nil, fmt.Errorf("user with oidc_subject %q %w", subject, ErrNotFound)
	case 1:
		return users[0], nil
	default:
		return nil, fmt.Errorf("multiple users share oidc_subject: %w", ErrConflict)
	}
}

func (p *PostgresRepository) ListUsers(ctx context.Context, orgID string) ([]*domain.User, error) {
	if p.pool == nil {
		return p.mem.ListUsers(ctx, orgID)
	}
	rows, err := p.pool.Query(ctx, `SELECT `+userSelectCols+` FROM users WHERE org_id = $1 ORDER BY created_at ASC LIMIT 1001`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var users []*domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (p *PostgresRepository) DeleteUser(ctx context.Context, id string) error {
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var orgID, teamID string
		err = tx.QueryRow(ctx, `DELETE FROM users WHERE id = $1 RETURNING org_id, COALESCE(team_id, '')`, id).Scan(&orgID, &teamID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("user %q %w", id, ErrNotFound)
			}
			return err
		}
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeUser,
			EntityID:  id,
			OrgID:     orgID,
			TeamID:    teamID,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	if err := p.mem.DeleteUser(ctx, id); err != nil && p.pool == nil {
		return err
	}
	return nil
}

func (p *PostgresRepository) GetUserByOrgAndOIDCSubject(ctx context.Context, orgID, subject string) (*domain.User, error) {
	return p.GetUserByOIDCIdentity(ctx, orgID, "", subject)
}

func (p *PostgresRepository) GetUserByOIDCIdentity(ctx context.Context, orgID, issuer, subject string) (*domain.User, error) {
	if subject == "" || (orgID == "" && issuer != "") {
		return nil, fmt.Errorf("user with org_id %q issuer %q and oidc_subject %q %w", orgID, issuer, subject, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetUserByOIDCIdentity(ctx, orgID, issuer, subject)
	}
	query := `SELECT ` + userSelectCols + ` FROM users WHERE oidc_subject = $1 AND oidc_issuer = $2`
	args := []any{subject, issuer}
	if orgID != "" {
		query += ` AND org_id = $3`
		args = append(args, orgID)
	}
	rows, err := p.pool.Query(ctx, query+` LIMIT 2`, args...)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*domain.User, error) { return scanUser(row) })
	if err != nil {
		return nil, err
	}
	switch len(users) {
	case 0:
		return nil, fmt.Errorf("user with org_id %q issuer %q and oidc_subject %q %w", orgID, issuer, subject, ErrNotFound)
	case 1:
		return users[0], nil
	default:
		return nil, fmt.Errorf("multiple users share oidc identity: %w", ErrConflict)
	}
}

func (p *PostgresRepository) GetUserByOrgAndEmail(ctx context.Context, orgID, email string) (*domain.User, error) {
	orgID = strings.TrimSpace(orgID)
	email = strings.TrimSpace(email)
	if orgID == "" || email == "" {
		return nil, fmt.Errorf("user with org_id %q and email %q %w", orgID, email, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetUserByOrgAndEmail(ctx, orgID, email)
	}
	u, err := scanUser(p.pool.QueryRow(ctx, `SELECT `+userSelectCols+` FROM users WHERE org_id = $1 AND LOWER(email) = LOWER($2) LIMIT 1`, orgID, email))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user with org_id %q and email %q %w", orgID, email, ErrNotFound)
		}
		return nil, err
	}
	_ = p.mem.CreateUser(ctx, u)
	return u, nil
}

// Deprecated: Use GetUserByOrgAndEmail for tenant-scoped lookups.
func (p *PostgresRepository) GetUserByEmail(ctx context.Context, email string) (*domain.User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, fmt.Errorf("user with email %q %w", email, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetUserByEmail(ctx, email)
	}
	rows, err := p.pool.Query(ctx, `SELECT `+userSelectCols+` FROM users WHERE LOWER(email) = LOWER($1) LIMIT 2`, email)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*domain.User, error) { return scanUser(row) })
	if err != nil {
		return nil, err
	}
	switch len(users) {
	case 0:
		return nil, fmt.Errorf("user with email %q %w", email, ErrNotFound)
	case 1:
		_ = p.mem.CreateUser(ctx, users[0])
		return users[0], nil
	default:
		return nil, fmt.Errorf("multiple users share email across organizations: %w", ErrConflict)
	}
}

func (p *PostgresRepository) GetUserBySCIMExternalID(ctx context.Context, orgID, externalID string) (*domain.User, error) {
	orgID = strings.TrimSpace(orgID)
	externalID = strings.TrimSpace(externalID)
	if orgID == "" || externalID == "" {
		return nil, fmt.Errorf("user with org_id %q and scim_external_id %q %w", orgID, externalID, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetUserBySCIMExternalID(ctx, orgID, externalID)
	}
	u, err := scanUser(p.pool.QueryRow(ctx, `SELECT `+userSelectCols+` FROM users WHERE org_id = $1 AND scim_external_id = $2 LIMIT 1`, orgID, externalID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user with org_id %q and scim_external_id %q %w", orgID, externalID, ErrNotFound)
		}
		return nil, err
	}
	_ = p.mem.CreateUser(ctx, u)
	return u, nil
}

func (p *PostgresRepository) GetOrCreateUserByOIDCSubject(ctx context.Context, user *domain.User) (*domain.User, bool, error) {
	if user == nil || strings.TrimSpace(user.OrgID) == "" {
		return nil, false, fmt.Errorf("org_id is required to provision user")
	}
	if p.pool == nil {
		return p.mem.GetOrCreateUserByOIDCSubject(ctx, user)
	}

	cp := *user
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.IsActive && strings.TrimSpace(cp.SCIMExternalID) == "" {
		cp.SCIMActive = true
	}
	now := time.Now().UTC()
	cp.BudgetResetPeriod, cp.BudgetResetAt = resolveBudgetResetSchedule(cp.BudgetResetPeriod, cp.BudgetResetAt, now)

	const q = `
		INSERT INTO users (
			id, org_id, team_id, email, name, role, oidc_subject, oidc_issuer, scim_external_id, scim_active,
			max_budget_micros, soft_budget_micros, throttle_on_budget_exceeded, budget_fallbacks, spent_micros, budget_reset_period, budget_reset_at,
			rpm_limit, tpm_limit, max_concurrent_requests, batch_enqueued_token_limit, is_active
		) VALUES ($1,$2,NULLIF($3,''),$4,$5,$6,NULLIF($7,''),$8,NULLIF($9,''),$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
		ON CONFLICT DO NOTHING`
	tag, err := p.pool.Exec(ctx, q,
		cp.ID, cp.OrgID, cp.TeamID, cp.Email, cp.Name, string(cp.Role), cp.OIDCSubject, cp.OIDCIssuer, cp.SCIMExternalID, cp.SCIMActive,
		cp.MaxBudgetMicros, cp.SoftBudgetMicros, cp.ThrottleOnBudgetExceeded, marshalBudgetFallbacks(cp.BudgetFallbacks), cp.SpentMicros, string(cp.BudgetResetPeriod), cp.BudgetResetAt,
		cp.RPMLimit, cp.TPMLimit, cp.MaxConcurrentRequests, cp.BatchEnqueuedTokenLimit, cp.IsActive,
	)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() > 0 {
		created, getErr := p.GetUser(ctx, cp.ID)
		if getErr == nil && created != nil {
			return created, true, nil
		}
		_ = p.mem.CreateUser(ctx, &cp)
		return &cp, true, nil
	}

	// Concurrent creation or pre-existing user: re-read deterministically by (org_id, oidc_issuer, oidc_subject), then email.
	if cp.OIDCSubject != "" {
		existing, err := p.GetUserByOIDCIdentity(ctx, cp.OrgID, cp.OIDCIssuer, cp.OIDCSubject)
		if err == nil && existing != nil {
			return existing, false, nil
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, false, err
		}
	}
	if cp.Email != "" {
		existing, err := p.GetUserByOrgAndEmail(ctx, cp.OrgID, cp.Email)
		if err == nil && existing != nil {
			if existing.OIDCIssuer != "" || cp.OIDCIssuer != "" || (existing.OIDCSubject != "" && cp.OIDCSubject != "" && existing.OIDCSubject != cp.OIDCSubject) {
				return nil, false, fmt.Errorf("user identity conflict: %w", ErrConflict)
			}
			return existing, false, nil
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, false, err
		}
	}
	return nil, false, fmt.Errorf("failed to resolve or provision user for org %q", cp.OrgID)
}

const jwtKeyMappingSelectCols = `id, org_id, issuer, claim_name, claim_value, virtual_key_id, created_at`

func scanJWTKeyMapping(row rowScanner) (*domain.JWTKeyMapping, error) {
	var m domain.JWTKeyMapping
	if err := row.Scan(&m.ID, &m.OrgID, &m.Issuer, &m.ClaimName, &m.ClaimValue, &m.VirtualKeyID, &m.CreatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}

func (p *PostgresRepository) CreateJWTKeyMapping(ctx context.Context, mapping *domain.JWTKeyMapping) error {
	if mapping == nil {
		return fmt.Errorf("jwt key mapping is required")
	}
	if strings.TrimSpace(mapping.OrgID) == "" ||
		strings.TrimSpace(mapping.Issuer) == "" ||
		strings.TrimSpace(mapping.ClaimName) == "" ||
		strings.TrimSpace(mapping.ClaimValue) == "" ||
		strings.TrimSpace(mapping.VirtualKeyID) == "" {
		return fmt.Errorf("org_id, issuer, claim_name, claim_value, and virtual_key_id are required")
	}
	if p.pool == nil {
		return p.mem.CreateJWTKeyMapping(ctx, mapping)
	}
	if mapping.ID == "" {
		mapping.ID = uuid.NewString()
	}
	const q = `
		INSERT INTO jwt_key_mappings (id, org_id, issuer, claim_name, claim_value, virtual_key_id)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at`
	if err := p.pool.QueryRow(ctx, q,
		mapping.ID, mapping.OrgID, mapping.Issuer, mapping.ClaimName, mapping.ClaimValue, mapping.VirtualKeyID,
	).Scan(&mapping.CreatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("jwt key mapping already exists: %w", ErrConflict)
		}
		return err
	}
	_ = p.mem.CreateJWTKeyMapping(ctx, mapping)
	return nil
}

func (p *PostgresRepository) GetJWTKeyMapping(ctx context.Context, id string) (*domain.JWTKeyMapping, error) {
	if p.pool == nil {
		return p.mem.GetJWTKeyMapping(ctx, id)
	}
	m, err := scanJWTKeyMapping(p.pool.QueryRow(ctx, `SELECT `+jwtKeyMappingSelectCols+` FROM jwt_key_mappings WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("jwt key mapping %q %w", id, ErrNotFound)
		}
		return nil, err
	}
	return m, nil
}

func (p *PostgresRepository) ListJWTKeyMappings(ctx context.Context, orgID string) ([]*domain.JWTKeyMapping, error) {
	if p.pool == nil {
		return p.mem.ListJWTKeyMappings(ctx, orgID)
	}
	var (
		rows pgx.Rows
		err  error
	)
	if orgID != "" {
		rows, err = p.pool.Query(ctx, `SELECT `+jwtKeyMappingSelectCols+` FROM jwt_key_mappings WHERE org_id = $1 ORDER BY created_at ASC, id ASC LIMIT 1001`, orgID)
	} else {
		rows, err = p.pool.Query(ctx, `SELECT `+jwtKeyMappingSelectCols+` FROM jwt_key_mappings ORDER BY created_at ASC, id ASC LIMIT 1001`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.JWTKeyMapping
	for rows.Next() {
		m, scanErr := scanJWTKeyMapping(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) DeleteJWTKeyMapping(ctx context.Context, id string) error {
	if p.pool == nil {
		return p.mem.DeleteJWTKeyMapping(ctx, id)
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM jwt_key_mappings WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("jwt key mapping %q %w", id, ErrNotFound)
	}
	_ = p.mem.DeleteJWTKeyMapping(ctx, id)
	return nil
}

func (p *PostgresRepository) ResolveJWTKeyMapping(ctx context.Context, orgID, issuer, claimName, claimValue string) (*domain.JWTKeyMapping, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, fmt.Errorf("jwt key mapping %w", ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.ResolveJWTKeyMapping(ctx, orgID, issuer, claimName, claimValue)
	}
	m, err := scanJWTKeyMapping(p.pool.QueryRow(ctx,
		`SELECT `+jwtKeyMappingSelectCols+` FROM jwt_key_mappings WHERE org_id = $1 AND issuer = $2 AND claim_name = $3 AND claim_value = $4 LIMIT 1`,
		orgID, issuer, claimName, claimValue,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("jwt key mapping %w", ErrNotFound)
		}
		return nil, err
	}
	return m, nil
}

func (p *PostgresRepository) CreateOperatorSession(ctx context.Context, session *domain.OperatorSession) error {
	if session == nil {
		return fmt.Errorf("operator session is required")
	}
	if strings.TrimSpace(session.UserID) == "" ||
		strings.TrimSpace(session.OrgID) == "" ||
		strings.TrimSpace(session.Role) == "" ||
		strings.TrimSpace(session.CSRFToken) == "" ||
		session.ExpiresAt.IsZero() {
		return fmt.Errorf("user_id, org_id, role, csrf_token, and expires_at are required")
	}
	if p.pool == nil {
		return p.mem.CreateOperatorSession(ctx, session)
	}
	if strings.TrimSpace(session.ID) == "" {
		session.ID = uuid.NewString()
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	const q = `
		INSERT INTO operator_sessions (id, user_id, org_id, role, provider_id, csrf_token, encrypted_id_token, encrypted_id_token_dek, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`
	if _, err := p.pool.Exec(ctx, q,
		session.ID,
		session.UserID,
		session.OrgID,
		session.Role,
		session.ProviderID,
		session.CSRFToken,
		session.EncryptedIDToken,
		session.EncryptedIDTokenDEK,
		session.ExpiresAt.UTC(),
		session.RevokedAt,
		session.CreatedAt.UTC(),
	); err != nil {
		return err
	}
	if p.mem != nil {
		_ = p.mem.CreateOperatorSession(ctx, session)
	}
	return nil
}

func (p *PostgresRepository) GetOperatorSession(ctx context.Context, id string) (*domain.OperatorSession, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("operator session %q %w", id, ErrNotFound)
	}
	if p.pool == nil {
		return p.mem.GetOperatorSession(ctx, id)
	}
	const q = `
		SELECT id, user_id, org_id, role, COALESCE(provider_id, ''), csrf_token, COALESCE(encrypted_id_token, ''), COALESCE(encrypted_id_token_dek, ''), expires_at, revoked_at, created_at
		FROM operator_sessions
		WHERE id = $1`
	var sess domain.OperatorSession
	if err := p.pool.QueryRow(ctx, q, id).Scan(
		&sess.ID,
		&sess.UserID,
		&sess.OrgID,
		&sess.Role,
		&sess.ProviderID,
		&sess.CSRFToken,
		&sess.EncryptedIDToken,
		&sess.EncryptedIDTokenDEK,
		&sess.ExpiresAt,
		&sess.RevokedAt,
		&sess.CreatedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("operator session %q %w", id, ErrNotFound)
		}
		return nil, err
	}
	return &sess, nil
}

func (p *PostgresRepository) RevokeOperatorSession(ctx context.Context, id string, revokedAt time.Time) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("operator session id is required")
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	} else {
		revokedAt = revokedAt.UTC()
	}
	if p.pool == nil {
		return p.mem.RevokeOperatorSession(ctx, id, revokedAt)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		UPDATE operator_sessions
		SET revoked_at = COALESCE(revoked_at, $2),
		    encrypted_id_token = '',
		    encrypted_id_token_dek = ''
		WHERE id = $1
		RETURNING org_id`
	var orgID string
	if err := tx.QueryRow(ctx, q, id, revokedAt).Scan(&orgID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("operator session %q %w", id, ErrNotFound)
		}
		return err
	}
	if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
		EventType: InvalidationEventTypeSessionRevoked,
		EntityID:  id,
		OrgID:     orgID,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if p.mem != nil {
		_ = p.mem.RevokeOperatorSession(ctx, id, revokedAt)
	}
	return nil
}

func (p *PostgresRepository) RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	_, err := p.RevokeAllUserSessionsReturningIDs(ctx, userID, revokedAt)
	return err
}

func (p *PostgresRepository) RevokeAllUserSessionsReturningIDs(ctx context.Context, userID string, revokedAt time.Time) ([]string, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("user_id is required")
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	} else {
		revokedAt = revokedAt.UTC()
	}
	if p.pool == nil {
		return p.mem.RevokeAllUserSessionsReturningIDs(ctx, userID, revokedAt)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const q = `
		UPDATE operator_sessions
		SET revoked_at = $2,
		    encrypted_id_token = '',
		    encrypted_id_token_dek = ''
		WHERE user_id = $1 AND revoked_at IS NULL
		RETURNING id, org_id`
	rows, err := tx.Query(ctx, q, userID, revokedAt)
	if err != nil {
		return nil, err
	}
	type revokedSessionRow struct {
		id    string
		orgID string
	}
	var revoked []revokedSessionRow
	var ids []string
	for rows.Next() {
		var r revokedSessionRow
		if scanErr := rows.Scan(&r.id, &r.orgID); scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		if r.id != "" {
			ids = append(ids, r.id)
			revoked = append(revoked, r)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, r := range revoked {
		if _, err := appendAuthInvalidationEventTx(ctx, tx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeSessionRevoked,
			EntityID:  r.id,
			OrgID:     r.orgID,
		}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if p.mem != nil {
		_ = p.mem.RevokeAllUserSessions(ctx, userID, revokedAt)
	}
	return ids, nil
}
