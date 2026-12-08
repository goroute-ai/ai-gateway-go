import React, { useState, useEffect, useMemo, useDeferredValue, Suspense, lazy } from 'react';
import { useQuery } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { useUrlParam } from '../hooks/useUrlState';
import { Badge } from '../components/common/Badge';
import { Modal, CARD_CLS, THEAD_CLS } from '../components/common/Modal';
import { TabList, tabPanelProps } from '../components/common/TabList';
import { CodeBlock } from '../components/common/CodeBlock';
import { JsonDiffViewer } from '../components/common/JsonDiffViewer';
import { ErrorAlert } from '../components/common/ErrorAlert';
import { CopyChip } from '../ui/CopyChip';
import { BarList } from '../ui/charts/BarList';
import { SegmentedBar } from '../ui/charts/SegmentedBar';
import { formatMicrosAsUSD } from '../utils/money';
import { SpendEvent, AuditLog } from '../types';
import {
  DollarSign,
  Activity,
  AlertTriangle,
  Clock,
  Layers,
  RefreshCw,
  Search,
} from 'lucide-react';

const QuotasTab = lazy(() => import('./finops/QuotasTab').then((m) => ({ default: m.QuotasTab })));
const INSPECT_BTN = 'px-2 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs transition inline-flex items-center gap-1';

const SpendBreakdownCard: React.FC<{
  title: string;
  icon: React.ReactNode;
  entries?: Record<string, number>;
  totalCostMicros: number;
  barClass: string;
  emptyText: string;
  limit?: number;
  nameMap?: Record<string, string>;
  selectedKey?: string;
  onSelect?: (key: string) => void;
  formatMicroDollars: (m?: number) => string;
}> = ({
  title,
  icon,
  entries,
  totalCostMicros,
  barClass,
  emptyText,
  limit,
  nameMap,
  selectedKey,
  onSelect,
  formatMicroDollars,
}) => {
  const items = entries
    ? Object.entries(entries).map(([key, micros]) => ({
        key,
        label: (key && nameMap?.[key]) || key || 'unassigned',
        value: micros,
        formattedValue: formatMicroDollars(micros),
      }))
    : [];
  return (
    <div className={`${CARD_CLS} p-4`}>
      <h2 className="text-xs font-mono uppercase tracking-wider text-brand-muted mb-3 flex items-center gap-2">
        {icon}
        {title}
      </h2>
      <BarList
        title={title}
        items={items}
        totalValue={totalCostMicros}
        maxItems={limit}
        barClass={barClass}
        emptyText={emptyText}
        selectedKey={selectedKey}
        onSelect={onSelect}
        formatOtherValue={(sum) => formatMicroDollars(sum)}
      />
    </div>
  );
};

const FINOPS_TABS = ['spend', 'quotas', 'audit'] as const;
const FINOPS_RANGES = ['all', '24h', '7d', '30d'] as const;
type FinOpsRange = (typeof FINOPS_RANGES)[number];

function computeRangeBounds(range: FinOpsRange): { start?: string; end?: string } {
  if (range === 'all') return {};
  const now = Date.now();
  const hours = range === '24h' ? 24 : range === '7d' ? 24 * 7 : 24 * 30;
  return {
    start: new Date(now - hours * 3600 * 1000).toISOString(),
    end: new Date(now).toISOString(),
  };
}

export const FinOpsView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { canListOrgs, canWriteTeam } = usePermissions();
  const canLookupNames = canListOrgs || canWriteTeam;
  const [activeTab, setActiveTab] = useUrlParam<'spend' | 'quotas' | 'audit'>('tab', 'spend', FINOPS_TABS);
  const [range, setRange] = useUrlParam<FinOpsRange>('range', 'all', FINOPS_RANGES);
  const [selectedSpendEvent, setSelectedSpendEvent] = useState<SpendEvent | null>(null);
  const [selectedAuditLog, setSelectedAuditLog] = useState<AuditLog | null>(null);
  const [searchFilter, setSearchFilter] = useUrlParam('q', '');
  const [spendFilterMode, setSpendFilterMode] = useState<'all' | 'cache_hits' | 'semantic_embed'>('all');
  const [spendOffset, setSpendOffset] = useState(0);
  const [auditActor, setAuditActor] = useState('');
  const [auditAction, setAuditAction] = useState('');
  const [auditResource, setAuditResource] = useState('');
  const [auditResourceId, setAuditResourceId] = useState('');
  const [auditCursorStack, setAuditCursorStack] = useState<string[]>([]);
  const auditCursor = auditCursorStack[auditCursorStack.length - 1] || '';
  const [logLimit, setLogLimit] = useState(50);

  useEffect(() => {
    setSpendOffset(0);
    setAuditCursorStack([]);
  }, [activeOrgId]);

  const { data: teamsData } = useQuery({
    queryKey: ['admin', 'teams', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listTeams(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId && canLookupNames,
    staleTime: 60000,
    retry: false,
  });
  const { data: keysData } = useQuery({
    queryKey: ['admin', 'keys', sessionVersion, activeOrgId, 'names'],
    queryFn: () => adminApi.listKeys(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId && canLookupNames,
    staleTime: 60000,
    retry: false,
  });
  const { data: usersData } = useQuery({
    queryKey: ['admin', 'users', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listUsers(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId && canListOrgs,
    staleTime: 60000,
    retry: false,
  });

  const teamNames = useMemo(
    () => Object.fromEntries((teamsData?.data || []).map((t) => [t.id, t.name])),
    [teamsData]
  );
  const keyNames = useMemo(
    () => Object.fromEntries((keysData?.data || []).map((k) => [k.id, k.name])),
    [keysData]
  );
  const userNames = useMemo(
    () => Object.fromEntries((usersData?.data || []).map((u) => [u.id, u.email || u.name || u.id])),
    [usersData]
  );

  // Spend summary query
  const {
    data: summary,
    isLoading: isSummaryLoading,
    isError: isSummaryError,
    error: summaryError,
    refetch: refetchSummary,
  } = useQuery({
    queryKey: ['admin', 'spend-summary', sessionVersion, activeOrgId, range],
    queryFn: () => {
      const bounds = computeRangeBounds(range);
      return adminApi.getSpendSummary(adminKey, {
        org_id: activeOrgId || undefined,
        start: bounds.start,
        end: bounds.end,
      });
    },
    enabled: isUnlocked,
    refetchInterval: 15000,
  });

  // Spend event logs query
  const {
    data: spendLogsData,
    isLoading: isLogsLoading,
    isError: isLogsError,
    error: logsError,
    refetch: refetchLogs,
  } = useQuery({
    queryKey: ['admin', 'spend-logs', sessionVersion, activeOrgId, logLimit, spendOffset],
    queryFn: () =>
      adminApi.listSpendLogs(adminKey, {
        org_id: activeOrgId || undefined,
        limit: logLimit,
        offset: spendOffset > 0 ? spendOffset : undefined,
      }),
    enabled: isUnlocked && activeTab === 'spend',
    refetchInterval: spendOffset === 0 ? 10000 : false,
  });

  // Audit logs query (server-side filtered + keyset cursor pagination)
  const {
    data: auditLogsData,
    isLoading: isAuditLoading,
    isError: isAuditError,
    error: auditError,
    refetch: refetchAudit,
  } = useQuery({
    queryKey: [
      'admin',
      'audit-logs',
      sessionVersion,
      activeOrgId,
      logLimit,
      range,
      auditActor,
      auditAction,
      auditResource,
      auditResourceId,
      auditCursor,
    ],
    queryFn: () => {
      const bounds = computeRangeBounds(range);
      return adminApi.listAuditLogs(adminKey, {
        org_id: activeOrgId || undefined,
        actor_id: auditActor.trim() || undefined,
        action: auditAction.trim() || undefined,
        resource: auditResource.trim() || undefined,
        resource_id: auditResourceId.trim() || undefined,
        since: bounds.start,
        until: bounds.end,
        cursor: auditCursor || undefined,
        limit: logLimit,
      });
    },
    enabled: isUnlocked && activeTab === 'audit',
    refetchInterval: auditCursor ? false : 10000,
  });

  const spendLogs = spendLogsData?.data || [];
  const auditLogs = auditLogsData?.data || [];

  const deferredSearch = useDeferredValue(searchFilter);
  const term = deferredSearch.trim().toLowerCase();
  const matchTerm = (...vals: (string | undefined)[]) =>
    !term || vals.some((v) => v?.toLowerCase().includes(term));
  const filteredSpendLogs = spendLogs.filter((e) => {
    if (spendFilterMode === 'cache_hits' && !e.cache_hit) return false;
    if (spendFilterMode === 'semantic_embed' && e.endpoint !== '_internal/semantic_cache') return false;
    return matchTerm(
      e.request_id,
      e.trace_id,
      e.provider,
      e.resolved_model,
      e.team_id,
      e.user_id,
      e.virtual_key_id,
      e.endpoint,
      e.protocol,
      e.deployment_id
    );
  });
  const filteredAuditLogs = auditLogs.filter((l) =>
    matchTerm(l.action, l.resource, l.resource_id, l.actor_id)
  );

  const tokenBreakdown = useMemo(() => {
    let prompt = 0;
    let cached = 0;
    let reasoning = 0;
    let completion = 0;
    for (const evt of spendLogs) {
      const c = evt.usage?.cached_prompt_tokens ?? 0;
      const r = evt.usage?.reasoning_tokens ?? 0;
      const p = Math.max(0, (evt.usage?.prompt_tokens ?? 0) - c);
      const comp = Math.max(0, (evt.usage?.completion_tokens ?? 0) - r);
      prompt += p;
      cached += c;
      reasoning += r;
      completion += comp;
    }
    return { prompt, cached, reasoning, completion, total: prompt + cached + reasoning + completion };
  }, [spendLogs]);

  const handleCrossFilter = (key: string) => {
    if (!key) return;
    setActiveTab('spend');
    setSearchFilter(searchFilter === key ? '' : key);
  };

  const formatMicroDollars = (micros?: number) => formatMicrosAsUSD(micros, 4, 6);

  const totalCostMicros = summary?.total_cost_micros ?? 0;
  const totalRequests = summary?.total_requests ?? 0;
  const totalTokens = summary?.total_tokens ?? 0;
  const avgCostPerReqMicros = totalRequests > 0 ? Math.round(totalCostMicros / totalRequests) : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-brand-title flex items-center gap-2">
            <DollarSign className="w-5 h-5 text-accent-primary" aria-hidden="true" />
            FinOps & Spend Governance
          </h1>
          <p className="text-xs text-brand-muted mt-1">
            Real-time micro-dollar ($1 = 1,000,000 µ$) ledger accounting and administrative audit trail.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex rounded border border-border-subtle bg-surface-input p-0.5 text-xs font-mono" role="group" aria-label="Time range">
            {([
              ['24h', '24h'],
              ['7d', '7d'],
              ['30d', '30d'],
              ['all', 'All time'],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                aria-pressed={range === val}
                onClick={() => {
                  setRange(val);
                  setAuditCursorStack([]);
                }}
                className={`px-2 py-1 rounded transition whitespace-nowrap ${
                  range === val
                    ? 'bg-accent-soft text-accent-primary font-semibold'
                    : 'text-brand-muted hover:text-brand-title'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => {
              refetchSummary();
              if (activeTab === 'spend') refetchLogs();
              else refetchAudit();
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-surface-base border border-border-subtle hover:border-border-strong text-brand-body hover:text-brand-title rounded text-xs transition whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {/* Aggregate FinOps Metrics Grid */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[
          { label: 'Cumulative Spend', icon: <DollarSign className="w-4 h-4 text-status-success" />, val: formatMicroDollars(totalCostMicros), sub: `${totalCostMicros.toLocaleString()} µ$ ledger balance` },
          { label: 'Total Invocations', icon: <Activity className="w-4 h-4 text-accent-primary" />, val: totalRequests.toLocaleString(), sub: 'Processed via active keys' },
          { label: 'Total Tokens', icon: <Layers className="w-4 h-4 text-accent-glow" />, val: totalTokens.toLocaleString(), sub: 'Prompt + Completion tokens' },
          { label: 'Avg Cost / Req', icon: <DollarSign className="w-4 h-4 text-status-warning" />, val: formatMicroDollars(avgCostPerReqMicros), sub: `${avgCostPerReqMicros.toLocaleString()} µ$ per request` },
        ].map((kpi) => (
          <div key={kpi.label} className={`${CARD_CLS} p-4`}>
            <div className="flex items-center justify-between text-brand-muted mb-1">
              <span className="text-xs font-mono uppercase tracking-wider">{kpi.label}</span>
              {kpi.icon}
            </div>
            <div className="text-2xl font-bold font-mono text-brand-title">{isSummaryLoading ? '...' : kpi.val}</div>
            <div className="text-xs text-brand-muted font-mono mt-1">{kpi.sub}</div>
          </div>
        ))}
      </div>

      {!!summary?.unpriced_requests && (
        <div role="alert" className="flex items-start gap-3 rounded-lg border status-warning p-4">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <p className="text-sm font-medium">Some usage has no verified price</p>
            <p className="mt-1 text-xs opacity-85">
              {summary.unpriced_requests.toLocaleString()} requests covering {summary.unpriced_tokens.toLocaleString()} tokens are excluded from the cost total. Review model pricing before using this total for billing.
            </p>
            {summary.unpriced_by_reason && Object.keys(summary.unpriced_by_reason).length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-xs">
                {Object.entries(summary.unpriced_by_reason).map(([reason, count]) => (
                  <span key={reason} className="px-2 py-0.5 rounded bg-surface-elevated border border-border-subtle">
                    {reason}: {count.toLocaleString()}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Error Alerts */}
      {isSummaryError && (
        <ErrorAlert error={summaryError} title="Failed to load spend summary" onRetry={() => refetchSummary()} />
      )}
      {activeTab === 'spend' && isLogsError && (
        <ErrorAlert error={logsError} title="Failed to load spend logs" onRetry={() => refetchLogs()} />
      )}
      {activeTab === 'audit' && isAuditError && (
        <ErrorAlert error={auditError} title="Failed to load audit logs" onRetry={() => refetchAudit()} />
      )}

      {/* Spend Breakdowns (Provider, Model, Team, User & Virtual Key) */}
      {summary && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {[
              { title: 'Spend by Provider', icon: <DollarSign className="w-4 h-4 text-accent-primary" aria-hidden="true" />, entries: summary.spend_by_provider, barClass: 'text-chart-1', emptyText: 'No provider spend yet', limit: 6 },
              { title: 'Top Models by Spend', icon: <Layers className="w-4 h-4 text-accent-glow" aria-hidden="true" />, entries: summary.spend_by_model, barClass: 'text-chart-2', emptyText: 'No model spend yet', limit: 5 },
              { title: 'Spend by Team', icon: <Layers className="w-4 h-4 text-status-success" aria-hidden="true" />, entries: summary.spend_by_team, barClass: 'text-chart-3', emptyText: 'No team spend yet', limit: 5, nameMap: teamNames },
              { title: 'Spend by User', icon: <Activity className="w-4 h-4 text-status-warning" aria-hidden="true" />, entries: summary.spend_by_user, barClass: 'text-chart-5', emptyText: 'No user spend yet', limit: 5, nameMap: userNames },
              { title: 'Top Virtual Keys by Spend', icon: <DollarSign className="w-4 h-4 text-status-info" aria-hidden="true" />, entries: summary.spend_by_virtual_key, barClass: 'text-chart-6', emptyText: 'No virtual key spend yet', limit: 5, nameMap: keyNames },
            ].map((b) => (
              <SpendBreakdownCard
                key={b.title}
                {...b}
                totalCostMicros={totalCostMicros}
                selectedKey={searchFilter}
                onSelect={handleCrossFilter}
                formatMicroDollars={formatMicroDollars}
              />
            ))}
          </div>

          {tokenBreakdown.total > 0 && (
            <div className={`${CARD_CLS} p-4 space-y-2`}>
              <div className="flex items-center justify-between gap-2 text-xs">
                <h2 className="font-mono uppercase tracking-wider text-brand-muted">
                  Token Composition (Current Page · {spendLogs.length} events)
                </h2>
                <span className="font-mono tabular-nums text-brand-title">
                  {tokenBreakdown.total.toLocaleString()} tokens
                </span>
              </div>
              <SegmentedBar
                title="Token Composition"
                segments={[
                  { key: 'prompt', label: 'Prompt', value: tokenBreakdown.prompt, colorClass: 'text-chart-1' },
                  { key: 'cached', label: 'Cached Prompt', value: tokenBreakdown.cached, colorClass: 'text-status-success' },
                  { key: 'reasoning', label: 'Reasoning', value: tokenBreakdown.reasoning, colorClass: 'text-chart-5' },
                  { key: 'completion', label: 'Completion', value: tokenBreakdown.completion, colorClass: 'text-chart-2' },
                ]}
              />
            </div>
          )}
        </div>
      )}

      {/* Navigation Tabs (Spend Logs, Quotas & Budgets, Audit Trail) */}
      <div className="border-b border-border-subtle">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabList
            idPrefix="finops"
            ariaLabel="FinOps sections"
            activeTab={activeTab}
            onChange={setActiveTab}
            tabs={[
              { id: 'spend', icon: <Layers className="w-4 h-4" aria-hidden="true" />, label: `Recent Spend Events (${spendLogs.length})` },
              { id: 'quotas', icon: <Clock className="w-4 h-4" aria-hidden="true" />, label: 'Quotas & Multi-Window Budgets' },
              { id: 'audit', icon: <AlertTriangle className="w-4 h-4" aria-hidden="true" />, label: `Administrative Audit Log (${auditLogs.length})` },
            ]}
          />

          {activeTab !== 'quotas' && (
            <div className="flex flex-wrap items-center gap-2 pb-2">
              {activeTab === 'spend' && (
                <div className="inline-flex rounded border border-border-subtle bg-surface-input p-0.5 text-xs font-mono">
                  {([
                    ['all', 'All'],
                    ['cache_hits', 'Cache Hits'],
                    ['semantic_embed', 'Semantic Cache'],
                  ] as const).map(([mode, label]) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setSpendFilterMode(mode)}
                      className={`px-2 py-0.5 rounded transition ${
                        spendFilterMode === mode
                          ? 'bg-accent-soft text-accent-primary font-semibold'
                          : 'text-brand-muted hover:text-brand-title'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-brand-muted absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  id="finops-search-filter"
                  name="finopsSearch"
                  type="text"
                  aria-label="Filter FinOps logs"
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder={activeTab === 'spend' ? 'Filter by request, trace, model, endpoint...' : 'Filter by action, resource...'}
                  className="pl-8 pr-3 py-1 text-xs bg-surface-input border border-border-subtle rounded text-brand-body placeholder-brand-muted focus:border-accent-primary font-mono w-56"
                />
              </div>
              <select
                id="finops-log-limit"
                name="finopsLogLimit"
                value={logLimit}
                onChange={(e) => {
                  setLogLimit(Number(e.target.value));
                  setSpendOffset(0);
                  setAuditCursorStack([]);
                }}
                aria-label="Records per page"
                className="bg-surface-input border border-border-subtle text-brand-body text-xs rounded px-2 py-1 font-mono"
              >
                <option value={25}>25 rows</option>
                <option value={50}>50 rows</option>
                <option value={100}>100 rows</option>
              </select>
            </div>
          )}
        </div>
      </div>

      {/* Tab 2: Quotas & Multi-Window Budgets (Lazy-Loaded) */}
      {activeTab === 'quotas' && (
        <div {...tabPanelProps('finops', 'quotas')}>
          <Suspense
            fallback={
              <div className="flex items-center justify-center py-12 text-brand-muted font-mono text-xs gap-2">
                <RefreshCw className="w-4 h-4 animate-spin text-accent-primary" aria-hidden="true" />
                <span>Loading quotas &amp; multi-window budgets...</span>
              </div>
            }
          >
            <QuotasTab />
          </Suspense>
        </div>
      )}

      {/* Tab 1: Spend Event Logs Table */}
      {activeTab === 'spend' && (
        <div {...tabPanelProps('finops', 'spend')} className={`${CARD_CLS} overflow-hidden`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-meta font-mono tabular-nums">
              <thead className={THEAD_CLS}>
                <tr>
                  {['Timestamp', 'Request ID', 'Resolved Model', 'Provider', 'Tokens (P/C/Total)', 'Cost (USD)', 'Latency', 'Actions'].map((h, i) => (
                    <th key={h} scope="col" className={`px-4 py-3${i === 7 ? ' text-right' : ''}`}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {isLogsLoading ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-brand-muted">
                      Loading spend events...
                    </td>
                  </tr>
                ) : filteredSpendLogs.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-brand-muted">
                      No spend events recorded matching the criteria.
                    </td>
                  </tr>
                ) : (
                  filteredSpendLogs.map((evt) => (
                    <tr key={evt.id || evt.request_id} className="hover:bg-surface-elevated/40 transition">
                      <td className="px-4 py-3 text-brand-muted whitespace-nowrap">
                        <span className="flex items-center gap-1.5">
                          <Clock className="w-3 h-3" />
                          {evt.created_at ? new Date(evt.created_at).toLocaleTimeString() : 'N/A'}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-brand-body">
                        {evt.request_id ? <CopyChip value={evt.request_id} label="Request ID" truncateAt={12} /> : 'N/A'}
                      </td>
                      <td className="px-4 py-3 text-brand-body">
                        <span className="font-medium text-accent-primary">{evt.resolved_model || evt.requested_model}</span>
                        {evt.requested_model && evt.requested_model !== evt.resolved_model && (
                          <span className="block text-xs text-brand-muted">via {evt.requested_model}</span>
                        )}
                        <div className="mt-0.5 flex flex-wrap gap-1">
                          {evt.endpoint === '_internal/semantic_cache' && (
                            <Badge variant="info" size="sm">semantic cache</Badge>
                          )}
                          {evt.protocol && evt.protocol !== 'inference' && (
                            <Badge variant="neutral" size="sm">{evt.protocol}</Badge>
                          )}
                          {evt.is_stream && <Badge variant="neutral" size="sm">SSE</Badge>}
                          {evt.fallback_attempted && <Badge variant="warning" size="sm">fallback</Badge>}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-brand-muted capitalize">
                        <Badge variant="neutral">{evt.provider || 'unknown'}</Badge>
                      </td>
                      <td className="px-4 py-3 text-brand-body whitespace-nowrap">
                        {evt.usage?.prompt_tokens ?? 0} / {evt.usage?.completion_tokens ?? 0}
                        <span className="block text-xs text-brand-muted font-bold">
                          {(evt.usage?.total_tokens ?? 0).toLocaleString()} tot
                        </span>
                      </td>
                      <td className="px-4 py-3 text-status-success whitespace-nowrap" title={`${evt.cost_micros?.toLocaleString() || 0} µ$`}>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-bold">{formatMicroDollars(evt.cost_micros)}</span>
                          {evt.cache_hit && <Badge variant="success" size="sm">CACHE HIT</Badge>}
                          {evt.pricing_status === 'unpriced' && <Badge variant="warning" size="sm">Unpriced</Badge>}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-brand-muted whitespace-nowrap">
                        {evt.latency_ms ? `${evt.latency_ms.toFixed(0)} ms` : '-'}
                        {evt.ttft_ms ? (
                          <span className="block text-xs text-brand-muted">TTFT {evt.ttft_ms} ms</span>
                        ) : null}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button onClick={() => setSelectedSpendEvent(evt)} className={INSPECT_BTN}>
                          <Search className="w-3 h-3" />
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {(spendOffset > 0 || spendLogs.length === logLimit) && (
            <div className="px-4 py-2.5 border-t border-border-subtle flex items-center justify-between text-xs font-mono text-brand-muted">
              <span>
                {spendLogs.length > 0
                  ? `Showing ${spendOffset + 1}–${spendOffset + spendLogs.length}`
                  : `No more events (offset ${spendOffset})`}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={spendOffset === 0}
                  onClick={() => setSpendOffset((o) => Math.max(0, o - logLimit))}
                  className="px-2.5 py-1 rounded border border-border-subtle text-brand-body hover:text-brand-title disabled:opacity-40"
                >
                  ← Previous
                </button>
                <button
                  type="button"
                  disabled={spendLogs.length < logLimit}
                  onClick={() => setSpendOffset((o) => o + logLimit)}
                  className="px-2.5 py-1 rounded border border-border-subtle text-brand-body hover:text-brand-title disabled:opacity-40"
                >
                  Next →
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Administrative Audit Trail Table */}
      {activeTab === 'audit' && (
        <div {...tabPanelProps('finops', 'audit')} className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <input id="finops-audit-actor" name="auditActor" aria-label="Filter audit logs by Actor ID" value={auditActor} onChange={(e) => { setAuditActor(e.target.value); setAuditCursorStack([]); }} placeholder="Actor ID..." className="px-2.5 py-1.5 rounded bg-surface-base border border-border-subtle text-brand-body w-40" />
            <input id="finops-audit-action" name="auditAction" aria-label="Filter audit logs by Action" value={auditAction} onChange={(e) => { setAuditAction(e.target.value); setAuditCursorStack([]); }} placeholder="Action (e.g. sso.role_synced)..." className="px-2.5 py-1.5 rounded bg-surface-base border border-border-subtle text-brand-body w-52" />
            <input id="finops-audit-resource" name="auditResource" aria-label="Filter audit logs by Resource" value={auditResource} onChange={(e) => { setAuditResource(e.target.value); setAuditCursorStack([]); }} placeholder="Resource (e.g. virtual_key)..." className="px-2.5 py-1.5 rounded bg-surface-base border border-border-subtle text-brand-body w-44" />
            <input id="finops-audit-resource-id" name="auditResourceId" aria-label="Filter audit logs by Resource ID" value={auditResourceId} onChange={(e) => { setAuditResourceId(e.target.value); setAuditCursorStack([]); }} placeholder="Resource ID..." className="px-2.5 py-1.5 rounded bg-surface-base border border-border-subtle text-brand-body w-40" />
            {(auditActor || auditAction || auditResource || auditResourceId || auditCursorStack.length > 0) && (
              <button type="button" onClick={() => { setAuditActor(''); setAuditAction(''); setAuditResource(''); setAuditResourceId(''); setAuditCursorStack([]); }} className="px-2.5 py-1.5 rounded border border-border-subtle text-brand-muted hover:text-brand-title">Reset</button>
            )}
            <div className="ml-auto flex items-center gap-2">
              {auditCursorStack.length > 0 && (
                <button
                  type="button"
                  onClick={() => setAuditCursorStack((stack) => stack.slice(0, -1))}
                  className="px-2.5 py-1.5 rounded border border-border-subtle text-brand-body hover:text-brand-title"
                >
                  ← Previous
                </button>
              )}
              {auditLogsData?.next_cursor && (
                <button
                  type="button"
                  onClick={() => setAuditCursorStack((stack) => [...stack, auditLogsData.next_cursor!])}
                  className="px-2.5 py-1.5 rounded border border-accent-primary/40 text-accent-primary hover:bg-accent-soft"
                >
                  Next Page →
                </button>
              )}
            </div>
          </div>
          <div className={`${CARD_CLS} overflow-hidden`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-meta font-mono tabular-nums">
              <thead className={THEAD_CLS}>
                <tr>
                  {['Timestamp', 'Action', 'Resource', 'Resource ID', 'Actor', 'Payload'].map((h, i) => (
                    <th key={h} scope="col" className={`px-4 py-3${i === 5 ? ' text-right' : ''}`}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {isAuditLoading ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-brand-muted">
                      Loading audit log trail...
                    </td>
                  </tr>
                ) : filteredAuditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-brand-muted">
                      No administrative audit records found.
                    </td>
                  </tr>
                ) : (
                  filteredAuditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-surface-elevated/40 transition">
                      <td className="px-4 py-3 text-brand-muted whitespace-nowrap">
                        <span className="flex items-center gap-1.5">
                          <Clock className="w-3 h-3" />
                          {log.created_at ? new Date(log.created_at).toLocaleString() : 'N/A'}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <Badge
                          variant={
                            log.action.includes('delete') || log.action.includes('revoke')
                              ? 'danger'
                              : log.action.includes('create')
                              ? 'success'
                              : 'primary'
                          }
                        >
                          {log.action}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-brand-body font-semibold">{log.resource}</td>
                      <td className="px-4 py-3 text-brand-muted truncate max-w-[160px]" title={log.resource_id}>
                        {log.resource_id}
                      </td>
                      <td className="px-4 py-3 text-brand-muted">
                        {log.actor_id || 'master-admin'}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button onClick={() => setSelectedAuditLog(log)} className={INSPECT_BTN}>
                          <Search className="w-3 h-3" />
                          Details
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
        </div>
      )}

      {/* Spend Event / Audit Log Inspector Modal */}
      {(selectedSpendEvent || selectedAuditLog) && (() => {
        const isSpend = !!selectedSpendEvent;
        const fields: Array<[string, string | number]> = isSpend
          ? [
              ['Trace ID:', selectedSpendEvent!.trace_id || '—'],
              ['Total Tokens:', (selectedSpendEvent!.usage?.total_tokens ?? 0).toLocaleString()],
              ['Cost (Micros):', `${selectedSpendEvent!.cost_micros?.toLocaleString() || 0} µ$`],
              ['Cost (USD):', formatMicroDollars(selectedSpendEvent!.cost_micros)],
              ['Provider:', selectedSpendEvent!.provider],
              ['Resolved Model:', selectedSpendEvent!.resolved_model],
              ['Protocol:', selectedSpendEvent!.protocol || 'inference'],
              ['Endpoint:', selectedSpendEvent!.endpoint || '—'],
              ['Status / Mode:', `${selectedSpendEvent!.status_code || 200}${selectedSpendEvent!.is_stream ? ' (SSE)' : ''}`],
              ['Cache Hit:', selectedSpendEvent!.cache_hit ? 'Yes ($0)' : 'No'],
              ['Latency / TTFT:', `${selectedSpendEvent!.latency_ms ? `${selectedSpendEvent!.latency_ms.toFixed(1)} ms` : '-'}${selectedSpendEvent!.ttft_ms ? ` · ${selectedSpendEvent!.ttft_ms} ms` : ''}`],
              ['Fallback / Retries:', `${selectedSpendEvent!.fallback_attempted ? 'Yes' : 'No'} / ${selectedSpendEvent!.retry_count ?? 0}`],
            ]
          : [
              ['Actor:', selectedAuditLog!.actor_id || 'master-admin'],
              ['Timestamp:', new Date(selectedAuditLog!.created_at).toLocaleString()],
              ['Target Resource:', selectedAuditLog!.resource],
              ['Resource ID:', selectedAuditLog!.resource_id],
            ];
        return (
          <Modal
            title={
              isSpend
                ? `Spend Event: ${selectedSpendEvent!.request_id || selectedSpendEvent!.id}`
                : `Audit Record: ${selectedAuditLog!.action} (${selectedAuditLog!.resource})`
            }
            isOpen
            onClose={() => { setSelectedSpendEvent(null); setSelectedAuditLog(null); }}
            size="lg"
          >
            <div className="space-y-4">
              <div className={`grid grid-cols-2 ${isSpend ? 'sm:grid-cols-3' : ''} gap-3 bg-surface-code border border-border-subtle rounded p-3 text-xs font-mono`}>
                {fields.map(([k, v]) => {
                  const isTrace = k === 'Trace ID:' && typeof v === 'string' && v !== '—';
                  return (
                    <div key={k}>
                      <span className="text-brand-muted block">{k}</span>
                      {isTrace ? (
                        <button
                          type="button"
                          onClick={() => void navigator.clipboard?.writeText(v)}
                          title={`Click to copy Trace ID: ${v}`}
                          className="text-accent-primary font-semibold truncate block max-w-full hover:underline cursor-pointer text-left"
                        >
                          {v}
                        </button>
                      ) : (
                        <span className="text-brand-title font-semibold truncate block" title={String(v)}>{v}</span>
                      )}
                    </div>
                  );
                })}
              </div>
              {!isSpend && (selectedAuditLog?.before_value || selectedAuditLog?.after_value) && (
                <div>
                  <div className="text-xs text-brand-muted font-mono block mb-1">
                    State Diff (Before vs. After):
                  </div>
                  <JsonDiffViewer before={selectedAuditLog.before_value} after={selectedAuditLog.after_value} />
                </div>
              )}
              <div>
                <div className="text-xs text-brand-muted font-mono block mb-1">
                  {isSpend ? 'Raw Ledger Record:' : 'Audit Details / Payload:'}
                </div>
                <CodeBlock
                  code={JSON.stringify(isSpend ? selectedSpendEvent : selectedAuditLog!.details || {}, null, 2)}
                  language="json"
                />
              </div>
            </div>
          </Modal>
        );
      })()}
    </div>
  );
};
