import React from 'react';
import { Badge } from '../../components/common/Badge';
import { SegmentedBar } from '../../ui/charts/SegmentedBar';
import { formatMicrosAsUSD } from '../../utils/money';
import type { Deployment, ModelGroup } from '../../types';
import { Pencil, Plus, Power, Trash2 } from 'lucide-react';

const TIER_COLORS = ['text-chart-1', 'text-chart-2', 'text-chart-3', 'text-chart-4', 'text-chart-5', 'text-chart-6'];

interface GroupsDeploymentsTabProps {
  groups: ModelGroup[];
  isLoading: boolean;
  deploymentsByGroup: Map<string, Deployment[]>;
  healthByDeploymentId?: Record<string, { status: string; latencyMs: number }>;
  canWriteOrg: boolean;
  onEditGroup: (g: ModelGroup) => void;
  onDeleteGroup: (id: string) => void;
  onAddDeployment: (groupId: string) => void;
  onToggleDeploymentStatus: (d: Deployment) => void;
  onEditDeployment: (d: Deployment) => void;
  onDeleteDeployment: (id: string) => void;
}

export const GroupsDeploymentsTab: React.FC<GroupsDeploymentsTabProps> = ({
  groups,
  isLoading,
  deploymentsByGroup,
  healthByDeploymentId = {},
  canWriteOrg,
  onEditGroup,
  onDeleteGroup,
  onAddDeployment,
  onToggleDeploymentStatus,
  onEditDeployment,
  onDeleteDeployment,
}) => (
  <div className="space-y-4">
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      {isLoading ? (
        <div className="col-span-full py-12 text-center text-brand-muted text-xs">
          Loading routing topologies...
        </div>
      ) : groups.length > 0 ? (
        groups.map((g) => {
          const deps = [...(deploymentsByGroup.get(g.id) || [])].sort(
            (a, b) => (a.priority ?? 1) - (b.priority ?? 1) || (b.weight ?? 0) - (a.weight ?? 0)
          );
          const activeDeps = deps.filter((d) => d.status === 'active' && (d.weight ?? 0) > 0);
          const primaryPriority = activeDeps[0]?.priority ?? 1;
          const activeWeighted = activeDeps.filter((d) => (d.priority ?? 1) === primaryPriority);
          return (
            <div
              key={g.id}
              className="p-5 rounded-xl border border-border-subtle bg-surface-base/90 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-base font-bold text-accent-primary">
                    {g.alias}
                  </span>
                  <Badge size="sm">{g.routing_strategy}</Badge>
                </div>
                <div className="flex items-center gap-1.5">
                  {canWriteOrg && (
                    <>
                      <button
                        type="button"
                        onClick={() => onEditGroup(g)}
                        className="p-1 text-brand-muted hover:text-brand-title"
                        aria-label={`Edit model group ${g.alias}`}
                        title="Edit Model Group"
                      >
                        <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteGroup(g.id)}
                        className="p-1 text-brand-muted hover:text-status-danger"
                        aria-label={`Delete model group ${g.alias}`}
                        title="Delete Model Group"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </>
                  )}
                  <span className="text-xs font-mono text-brand-muted">ID: {g.id}</span>
                </div>
              </div>

              {g.fallback_group_ids?.length ||
              g.context_window_fallbacks?.length ||
              g.content_policy_fallbacks?.length ||
              g.saturation_fallbacks?.length ||
              g.drop_unsupported_params ||
              g.disable_cooldowns ? (
                <div className="flex flex-wrap gap-1.5 text-xs font-mono">
                  {g.fallback_group_ids?.length ? (
                    <span className="px-1.5 py-0.5 rounded bg-surface-elevated border border-border-subtle text-brand-muted">
                      fb: {g.fallback_group_ids.join(' → ')}
                    </span>
                  ) : null}
                  {g.context_window_fallbacks?.length ? (
                    <span className="px-1.5 py-0.5 rounded status-info border">
                      ctx-fb: {g.context_window_fallbacks.map((f) => f.target).join(', ')}
                    </span>
                  ) : null}
                  {g.content_policy_fallbacks?.length ? (
                    <span className="px-1.5 py-0.5 rounded status-warning border">
                      policy-fb: {g.content_policy_fallbacks.map((f) => f.target).join(', ')}
                    </span>
                  ) : null}
                  {g.saturation_fallbacks?.length ? (
                    <span className="px-1.5 py-0.5 rounded bg-surface-elevated border border-border-subtle text-brand-body">
                      sat-fb: {g.saturation_fallbacks.map((f) => f.target).join(', ')}
                    </span>
                  ) : null}
                  {g.drop_unsupported_params ? (
                    <span className="px-1.5 py-0.5 rounded bg-accent-soft text-accent-primary border border-accent-primary/30">
                      drop-params
                    </span>
                  ) : null}
                  {g.disable_cooldowns ? (
                    <span className="px-1.5 py-0.5 rounded status-warning border">no-cooldown</span>
                  ) : null}
                </div>
              ) : null}

              <div className="space-y-1.5 pt-2 border-t border-border-subtle/50">
                <div className="flex items-center justify-between">
                  <div className="text-xs uppercase font-semibold text-brand-muted tracking-wider">
                    Configured Deployments ({deps.length})
                  </div>
                  {canWriteOrg && (
                    <button
                      type="button"
                      onClick={() => onAddDeployment(g.id)}
                      className="flex items-center gap-1 text-xs font-mono text-accent-primary hover:underline"
                    >
                      <Plus className="w-3 h-3" aria-hidden="true" />
                      Add Deployment
                    </button>
                  )}
                </div>
                {activeWeighted.length > 1 && (
                  <div className="py-1">
                    <SegmentedBar
                      title={`${g.alias} P:${primaryPriority} weight split`}
                      compact
                      segments={activeWeighted.map((d, i) => ({
                        key: d.id,
                        label: d.deployment_name || d.global_model_id,
                        value: d.weight ?? 0,
                        formattedValue: `W:${d.weight ?? 0}`,
                        colorClass: TIER_COLORS[i % TIER_COLORS.length],
                      }))}
                    />
                  </div>
                )}
                {deps.length > 0 ? (
                  deps.map((d) => {
                    const health = healthByDeploymentId[d.id];
                    return (
                    <div
                      key={d.id}
                      className="p-2 rounded bg-surface-elevated/40 border border-border-subtle/60 text-xs font-mono space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-brand-body truncate">
                          {d.deployment_name
                            ? `${d.deployment_name} (${d.global_model_id})`
                            : d.global_model_id}
                        </span>
                        <div className="flex items-center gap-1.5 text-xs text-brand-muted shrink-0">
                          {health && (
                            <Badge
                              size="sm"
                              variant={
                                health.status === 'healthy'
                                  ? 'success'
                                  : health.status === 'degraded'
                                    ? 'warning'
                                    : 'danger'
                              }
                            >
                              {health.status} · {health.latencyMs}ms
                            </Badge>
                          )}
                          {d.region && <span>{d.region}</span>}
                          <span className="px-1 rounded bg-surface-base border border-border-subtle text-brand-title">
                            P:{d.priority}
                          </span>
                          <span>W:{d.weight}</span>
                          {d.max_parallel_requests ? <span>Par:{d.max_parallel_requests}</span> : null}
                          <span
                            className={
                              d.status === 'active' ? 'text-status-success' : 'text-status-warning'
                            }
                          >
                            {d.status}
                          </span>
                          {canWriteOrg && (
                            <>
                              <button
                                type="button"
                                onClick={() => onToggleDeploymentStatus(d)}
                                className="p-0.5 text-brand-muted hover:text-brand-title"
                                aria-label={
                                  d.status === 'disabled'
                                    ? `Activate deployment ${d.deployment_name || d.global_model_id}`
                                    : `Drain deployment ${d.deployment_name || d.global_model_id}`
                                }
                                title={
                                  d.status === 'disabled'
                                    ? 'Activate Deployment'
                                    : 'Drain Deployment'
                                }
                              >
                                <Power className="w-3 h-3" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onEditDeployment(d)}
                                className="p-0.5 text-brand-muted hover:text-brand-title"
                                aria-label={`Edit deployment ${d.deployment_name || d.global_model_id}`}
                                title="Edit Deployment"
                              >
                                <Pencil className="w-3 h-3" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onDeleteDeployment(d.id)}
                                className="p-0.5 text-brand-muted hover:text-status-danger"
                                aria-label={`Delete deployment ${d.deployment_name || d.global_model_id}`}
                                title="Delete Deployment"
                              >
                                <Trash2 className="w-3 h-3" aria-hidden="true" />
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                      {d.tags?.length ||
                      (d.max_budget_micros && d.max_budget_micros > 0) ||
                      d.itpm_capacity ||
                      d.otpm_capacity ? (
                        <div className="flex flex-wrap items-center gap-1 text-xs">
                          {(d.tags || []).map((tag) => (
                            <span
                              key={tag}
                              className="px-1.5 py-0.5 rounded bg-accent-soft text-accent-primary border border-accent-primary/30"
                            >
                              #{tag}
                            </span>
                          ))}
                          {d.max_budget_micros && d.max_budget_micros > 0 ? (
                            <span className="px-1.5 py-0.5 rounded status-success border">
                              {formatMicrosAsUSD(d.max_budget_micros, 2, 2)}/
                              {d.budget_reset_period || 'never'}
                            </span>
                          ) : null}
                          {d.itpm_capacity ? (
                            <span className="px-1 rounded bg-surface-base border border-border-subtle">
                              ITPM:{d.itpm_capacity}
                            </span>
                          ) : null}
                          {d.otpm_capacity ? (
                            <span className="px-1 rounded bg-surface-base border border-border-subtle">
                              OTPM:{d.otpm_capacity}
                            </span>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                    );
                  })
                ) : (
                  <div className="text-xs text-brand-muted italic p-2">
                    No child deployments attached. Requests to this alias will resolve dynamically.
                  </div>
                )}
              </div>
            </div>
          );
        })
      ) : (
        <div className="col-span-full py-12 text-center text-brand-muted text-xs">
          No model groups configured yet. Click &quot;New Model Group&quot; to create aliases like &quot;fast&quot; or &quot;reasoning&quot;.
        </div>
      )}
    </div>
  </div>
);
