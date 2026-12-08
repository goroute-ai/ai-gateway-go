import React from 'react';
import { Activity } from 'lucide-react';
import { CARD_CLS } from '../../components/common/Modal';
import { Badge } from '../../components/common/Badge';
import { SegmentedBar } from '../../ui/charts/SegmentedBar';
import { Histogram } from '../../ui/charts/Histogram';
import { PipelineDiagram, PipelineStage } from '../../ui/charts/PipelineDiagram';
import type { GuardrailDefinition, GuardrailMetricSummary, GuardrailPolicy } from '../../types';

interface GuardrailMetricsCardProps {
  policy: GuardrailPolicy;
  defs: GuardrailDefinition[];
  metrics: GuardrailMetricSummary[];
}

export const GuardrailMetricsCard: React.FC<GuardrailMetricsCardProps> = ({
  policy,
  defs,
  metrics,
}) => {
  const enabledExternal = [...defs]
    .filter((d) => d.enabled)
    .sort((a, b) => (a.precedence ?? 100) - (b.precedence ?? 100));

  const stages: PipelineStage[] = [
    { key: 'req', label: 'Request', detail: 'pre_call' },
    {
      key: 'builtin',
      label: 'Built-in Policy',
      detail: policy.mode || 'enforce',
      tone: policy.mode === 'logging_only' ? 'warning' : 'accent',
    },
    ...enabledExternal.map((d) => ({
      key: d.id,
      label: d.name,
      detail: `P:${d.precedence ?? 100} · ${d.timeout_ms || 3000}ms · ${d.fail_open ? 'fail-open' : 'fail-closed'}`,
      tone: (d.fail_open ? 'warning' : 'neutral') as PipelineStage['tone'],
    })),
    { key: 'llm', label: 'Upstream LLM', tone: 'success' },
    { key: 'post', label: 'Response / Stream', detail: 'post_call' },
  ];

  return (
    <div className={`${CARD_CLS} p-5 space-y-5`}>
      <div className="space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2">
            <Activity className="w-4 h-4 text-accent-primary" aria-hidden="true" />
            Evaluation Pipeline &amp; Runtime Telemetry
          </h2>
          <p className="text-xs text-brand-muted mt-0.5">
            Ordered guardrail execution order and live decision/latency breakdown from gateway telemetry.
          </p>
        </div>
        <PipelineDiagram title="Guardrail evaluation pipeline" stages={stages} />
      </div>

      {metrics.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3 border-t border-border-subtle">
          {metrics.map((m) => {
            const dc = m.decision_counts || {};
            const avgMs = m.duration_count > 0 ? m.duration_sum_ms / m.duration_count : 0;
            return (
              <div
                key={`${m.guardrail}:${m.hook}`}
                className="p-4 rounded-lg bg-surface-elevated/40 border border-border-subtle space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono text-xs font-semibold text-brand-title truncate">
                      {m.guardrail}
                    </span>
                    <Badge variant="neutral" size="sm">{m.hook}</Badge>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-brand-muted">
                    {m.evaluations.toLocaleString()} evals · avg {avgMs.toFixed(1)} ms
                  </span>
                </div>

                <SegmentedBar
                  title={`${m.guardrail} decisions`}
                  compact
                  segments={[
                    { key: 'allow', label: 'Allow', value: dc.allow ?? 0, colorClass: 'text-status-success' },
                    { key: 'modify', label: 'Modify', value: (dc.modify ?? 0) + (dc.redact ?? 0), colorClass: 'text-chart-2' },
                    { key: 'flag', label: 'Flag', value: (dc.flag ?? 0) + (dc.audit ?? 0), colorClass: 'text-status-warning' },
                    { key: 'block', label: 'Block', value: dc.block ?? 0, colorClass: 'text-status-danger' },
                    { key: 'error', label: 'Error', value: m.errors ?? 0, colorClass: 'text-chart-6' },
                  ]}
                />

                {m.histogram_buckets?.length > 0 && (
                  <Histogram
                    title={`${m.guardrail} latency`}
                    buckets={m.histogram_buckets}
                    boundsMs={m.histogram_bound_ms || []}
                    cumulative
                  />
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
