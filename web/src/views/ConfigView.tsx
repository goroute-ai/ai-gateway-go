import React, { useState, useDeferredValue, useEffect, useMemo, useRef } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Settings, ShieldCheck, RefreshCw, Lock, Search, Copy, Check } from 'lucide-react';
import { adminApi } from '../api/admin';
import { queryKeys } from '../api/queryKeys';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { ErrorAlert, isPlatformAdminForbidden, ScopedRoleNotice } from '../components/common/ErrorAlert';
import { Badge } from '../components/common/Badge';
import type { GatewayConfig } from '../types';

const SECTIONS: [string, string][] = [
  ['server', 'Server & Transport'], ['logging', 'Logging'], ['otel', 'OpenTelemetry (OTLP)'],
  ['tracing', 'Tracing'], ['health', 'Health Probing'], ['audit', 'Audit & SIEM'],
  ['security', 'Network Security'], ['storage', 'Storage & Redis'], ['auth', 'Authentication'],
  ['router', 'Router & Reliability'], ['rate_limit', 'Rate Limits'], ['finops', 'FinOps Accounting'],
  ['discovery', 'Model Discovery'], ['cache', 'Response Cache'], ['guardrails', 'Guardrails'],
  ['mcp', 'MCP Protocol'], ['a2a', 'A2A Agents'], ['batch', 'Batch API'],
  ['realtime', 'Realtime API'], ['orchestrator', 'Orchestrator'], ['providers', 'Providers'],
  ['model_list', 'Static Models'],
];

function formatKey(key: string): string {
  return key.replace(/_/g, ' ');
}

function isRedactedValue(val: unknown): boolean {
  if (typeof val !== 'string') return false;
  const upper = val.toUpperCase();
  return upper.includes('REDACTED') || val === '***' || val === '********';
}

const ConfigValue: React.FC<{ value: unknown }> = ({ value }) => {
  if (value === null || value === undefined || value === '') {
    return <span className="text-brand-muted italic">—</span>;
  }
  if (typeof value === 'boolean') {
    return (
      <Badge variant={value ? 'success' : 'neutral'}>
        {value ? 'enabled' : 'disabled'}
      </Badge>
    );
  }
  if (typeof value === 'number') {
    return <span className="text-brand-title font-mono">{value.toLocaleString()}</span>;
  }
  if (typeof value === 'string') {
    if (isRedactedValue(value)) {
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border status-warning font-mono text-xs">
          <Lock className="w-2.5 h-2.5" />
          {value}
        </span>
      );
    }
    return <span className="text-brand-title font-mono break-all">{value}</span>;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return <span className="text-brand-muted italic">[]</span>;
    }
    const allObjects = value.every(
      (item) => item !== null && typeof item === 'object' && !Array.isArray(item)
    );
    if (allObjects) {
      const cols = Array.from(
        new Set(value.flatMap((row) => Object.keys(row as Record<string, unknown>)))
      ).slice(0, 6);
      if (cols.length > 0) {
        return (
          <div
            role="region"
            aria-label="Configuration table"
            tabIndex={0}
            className="w-full overflow-x-auto border border-border-subtle rounded mt-1"
          >
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-surface-elevated border-b border-border-subtle text-brand-muted">
                <tr>
                  {cols.map((c) => (
                    <th key={c} scope="col" className="px-2 py-1 font-medium">
                      {formatKey(c)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {value.map((row, rIdx) => {
                  const rec = row as Record<string, unknown>;
                  return (
                    <tr key={rIdx}>
                      {cols.map((c) => {
                        const cell = rec[c];
                        const display =
                          cell === null || cell === undefined
                            ? '—'
                            : typeof cell === 'object'
                              ? JSON.stringify(cell)
                              : String(cell);
                        return (
                          <td key={c} className="px-2 py-1 text-brand-body break-all">
                            {isRedactedValue(display) ? (
                              <span className="px-1 py-0.5 rounded border status-warning">{display}</span>
                            ) : (
                              display
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        );
      }
    }
    return (
      <div className="flex flex-wrap gap-1 justify-end">
        {value.map((item, idx) => (
          <span
            key={idx}
            className="px-1.5 py-0.5 rounded bg-surface-elevated border border-border text-xs font-mono text-brand-body break-all"
          >
            {typeof item === 'object' ? JSON.stringify(item) : String(item)}
          </span>
        ))}
      </div>
    );
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      return <span className="text-brand-muted italic">{'{}'}</span>;
    }
    return (
      <div className="w-full mt-1.5 pl-3 border-l border-border/70 space-y-1">
        {entries.map(([k, v]) => (
          <div key={k} className="flex items-start justify-between gap-3 text-xs">
            <span className="text-brand-muted font-mono shrink-0">{formatKey(k)}</span>
            <div className="text-right">
              <ConfigValue value={v} />
            </div>
          </div>
        ))}
      </div>
    );
  }
  return <span className="text-brand-body font-mono">{String(value)}</span>;
};

function matchesQuery(needle: string, key: string, val: unknown): boolean {
  if (!needle) return true;
  if (key.toLowerCase().includes(needle) || formatKey(key).toLowerCase().includes(needle)) {
    return true;
  }
  if (val === null || val === undefined) return false;
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return String(val).toLowerCase().includes(needle);
  }
  try {
    return JSON.stringify(val).toLowerCase().includes(needle);
  } catch {
    return false;
  }
}

const ConfigSectionCard: React.FC<{
  id: string;
  title: string;
  data: unknown;
  query: string;
  expanded: boolean;
  onToggle: () => void;
}> = ({ id, title, data, query, expanded, onToggle }) => {
  const isArr = Array.isArray(data);
  const rawEntries: [string, unknown][] = isArr
    ? data.map((m, i) => [
        m && typeof m === 'object' && 'model_name' in m && m.model_name
          ? String(m.model_name)
          : `#${i + 1}`,
        m,
      ])
    : data && typeof data === 'object'
      ? Object.entries(data as Record<string, unknown>)
      : [];

  const titleMatch = !query || title.toLowerCase().includes(query) || id.toLowerCase().includes(query);
  const entries = titleMatch
    ? rawEntries
    : rawEntries.filter(([k, v]) => matchesQuery(query, k, v));

  if (query && !titleMatch && entries.length === 0) return null;

  return (
    <div id={`config-section-${id}`} className="bg-surface-base border border-border rounded-xl p-4 space-y-3">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="w-full flex items-center justify-between gap-2 text-left"
      >
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-accent-primary shrink-0" aria-hidden="true" />
          <h2 className="text-xs font-bold text-brand-title">{title}</h2>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="neutral">
            {entries.length} {isArr ? 'items' : 'keys'}
          </Badge>
          <span className="text-xs font-mono text-brand-muted">{expanded ? '−' : '+'}</span>
        </div>
      </button>
      {expanded && (
        entries.length === 0 ? (
          <div className="text-xs text-brand-muted font-mono py-3 text-center border-t border-border">
            No fields configured.
          </div>
        ) : (
          <div className="divide-y divide-border/50 border-t border-border">
            {entries.map(([key, val]) => {
              const nested =
                (val !== null && typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0) ||
                (Array.isArray(val) && val.length > 0 && typeof val[0] === 'object');
              return (
                <div
                  key={key}
                  className={`py-2 text-xs ${
                    nested ? 'flex flex-col gap-1' : 'flex items-start justify-between gap-4'
                  }`}
                >
                  <span className="text-brand-muted font-mono text-xs shrink-0">{formatKey(key)}</span>
                  <div className={nested ? 'w-full' : 'text-right'}>
                    <ConfigValue value={val} />
                  </div>
                </div>
              );
            })}
          </div>
        )
      )}
    </div>
  );
};

const btn = 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-elevated border border-border text-xs font-mono text-brand-title whitespace-nowrap shrink-0';

export const ConfigView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion } = useAuth();
  const { isPlatformAdmin } = usePermissions();
  const canRotateKEK = isPlatformAdmin;
  const { data: config, isLoading, isFetching, isError, error, refetch } = useQuery<GatewayConfig>({
    queryKey: queryKeys.config(sessionVersion),
    queryFn: () => adminApi.getConfig(adminKey),
    enabled: isUnlocked && isPlatformAdmin,
    staleTime: 30000,
  });

  const [searchQuery, setSearchQuery] = useState('');
  const deferredQuery = useDeferredValue(searchQuery).trim().toLowerCase();
  const [collapsedIds, setCollapsedIds] = useState<Record<string, boolean>>({});
  const [copiedJson, setCopiedJson] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const [kekOpen, setKekOpen] = useState(false);
  const [newKek, setNewKek] = useState('');
  const [forceUnstaged, setForceUnstaged] = useState(false);
  const [confirmForceOpen, setConfirmForceOpen] = useState(false);
  const [stagingReport, setStagingReport] = useState<{
    candidate_fingerprint: string;
    live_replicas: string[];
    staged_replicas: string[];
    missing_replicas: string[];
    all_staged: boolean;
    verified: boolean;
    check_error?: string;
  } | null>(null);
  const [kekBusy, setKekBusy] = useState(false);
  const [kekErr, setKekErr] = useState<unknown>(null);
  const [kekMsg, setKekMsg] = useState<string | null>(null);

  const runDryRun = async () => {
    if (newKek.trim().length < 32) return;
    setKekBusy(true); setKekErr(null); setKekMsg(null);
    try {
      const r = await adminApi.rotateMasterKEK(adminKey, newKek.trim(), { dryRun: true });
      setStagingReport(r.staging ?? null);
    } catch (err) {
      setKekErr(err);
      setStagingReport(null);
    } finally {
      setKekBusy(false);
    }
  };

  const canConfirmRotate = Boolean(
    newKek.trim().length >= 32 &&
      (forceUnstaged || (stagingReport && stagingReport.verified && stagingReport.all_staged))
  );

  const executeRotateKek = async () => {
    setKekBusy(true); setKekErr(null);
    try {
      const r = await adminApi.rotateMasterKEK(adminKey, newKek.trim(), { forceUnstaged });
      setNewKek(''); setForceUnstaged(false); setStagingReport(null); setKekOpen(false);
      setConfirmForceOpen(false);
      const rewrappedSummary = r.rewrapped && Object.keys(r.rewrapped).length > 0
        ? ` Rewrapped: ${Object.entries(r.rewrapped).map(([k, v]) => `${k}=${String(v)}`).join(', ')}.`
        : '';
      setKekMsg(`${r.multi_pod_notice || 'Master KEK rotated successfully.'}${rewrappedSummary}`);
    } catch (err) { setKekErr(err); setConfirmForceOpen(false); } finally { setKekBusy(false); }
  };

  const submitKek = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfirmRotate) return;
    if (forceUnstaged && !(stagingReport && stagingReport.verified && stagingReport.all_staged)) {
      setConfirmForceOpen(true);
      return;
    }
    await executeRotateKek();
  };

  const sections = useMemo(
    () =>
      SECTIONS.map(([id, title]) => ({
        id,
        title,
        data:
          id === 'rate_limit'
            ? config?.rate_limit ?? config?.rate_limits
            : id === 'router'
              ? config?.router ?? config?.routing
              : config?.[id],
      })),
    [config]
  );

  const allCollapsed = sections.every((s) => collapsedIds[s.id]);
  const toggleAllSections = () => {
    if (allCollapsed) {
      setCollapsedIds({});
    } else {
      setCollapsedIds(Object.fromEntries(sections.map((s) => [s.id, true])));
    }
  };
  const copyConfigJson = () => {
    if (!config) return;
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(JSON.stringify(config, null, 2)).catch(() => {});
    }
    setCopiedJson(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopiedJson(false);
    }, 1800);
  };

  return (
    <div className="max-w-7xl mx-auto space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-brand-title flex items-center gap-2">
            <Settings className="w-5 h-5 text-accent-primary" aria-hidden="true" />Gateway Configuration
          </h1>
          <p className="text-xs text-brand-muted">Snapshot from <code className="font-mono text-accent-primary">/admin/v1/config</code></p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {isPlatformAdmin && config && (
            <button type="button" onClick={copyConfigJson} className={btn}>
              {copiedJson ? <Check className="w-3.5 h-3.5 text-status-success" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
              {copiedJson ? 'Copied JSON' : 'Copy JSON'}
            </button>
          )}
          {canRotateKEK && (
            <button type="button" onClick={() => setKekOpen((v) => !v)} className={btn}><Lock className="w-3.5 h-3.5" aria-hidden="true" />Rotate KEK</button>
          )}
          {isPlatformAdmin && (
            <button type="button" onClick={() => refetch()} disabled={isFetching} className={btn}><RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />Refresh</button>
          )}
        </div>
      </div>

      {canRotateKEK && kekOpen && (
        <form onSubmit={submitKek} className="space-y-3 p-3.5 rounded-lg bg-surface-base border border-border text-xs">
          <input id="config-kek-username" name="username" type="text" autoComplete="username" value="vault-kek" readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              id="config-new-kek"
              name="newKek"
              aria-label="New master KEK"
              autoComplete="new-password"
              type="password"
              minLength={32}
              required
              value={newKek}
              onChange={(e) => { setNewKek(e.target.value); setStagingReport(null); }}
              placeholder="New master KEK (>=32 chars or 64-hex)"
              className="flex-1 px-2.5 py-1.5 rounded bg-surface-elevated border border-border font-mono text-brand-title"
            />
            <button
              type="button"
              onClick={runDryRun}
              disabled={kekBusy || newKek.trim().length < 32}
              className="px-3 py-1.5 rounded bg-surface-elevated border border-border text-brand-title font-semibold hover:bg-surface-hover disabled:opacity-50"
            >
              Check Staging (Dry Run)
            </button>
            <button
              type="submit"
              disabled={kekBusy || !canConfirmRotate}
              className="px-3 py-1.5 rounded bg-accent-primary text-accent-contrast font-semibold disabled:opacity-50"
            >
              {kekBusy ? 'Rotating...' : 'Confirm Rotate'}
            </button>
          </div>
          {stagingReport && (
            <div className="p-2.5 rounded bg-surface-elevated border border-border-subtle font-mono text-xs space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={stagingReport.verified ? 'text-status-success font-bold' : 'text-status-danger font-bold'}>
                  {stagingReport.verified ? 'VERIFIED' : 'UNVERIFIED'}
                </span>
                <span className={stagingReport.all_staged ? 'text-status-success font-bold' : 'text-status-warning font-bold'}>
                  {stagingReport.all_staged ? 'ALL REPLICAS STAGED' : `MISSING: ${(stagingReport.missing_replicas || []).join(', ') || 'unknown'}`}
                </span>
                <span className="text-brand-muted">
                  Live: {(stagingReport.live_replicas || []).length} · Staged: {(stagingReport.staged_replicas || []).length}
                </span>
                {stagingReport.candidate_fingerprint && (
                  <span className="text-brand-muted">FP: {stagingReport.candidate_fingerprint.slice(0, 16)}</span>
                )}
              </div>
              {stagingReport.check_error && (
                <div className="text-status-danger">Check error: {stagingReport.check_error}</div>
              )}
            </div>
          )}
          <label htmlFor="config-force-unstaged" className="flex items-center gap-2 text-xs text-brand-muted cursor-pointer select-none">
            <input
              id="config-force-unstaged"
              name="forceUnstaged"
              type="checkbox"
              checked={forceUnstaged}
              onChange={(e) => setForceUnstaged(e.target.checked)}
            />
            <span>Force unstaged rotation (bypass replica staging check — audited)</span>
          </label>
        </form>
      )}
      {!!kekErr && <ErrorAlert error={kekErr} title="KEK rotation failed" />}
      {kekMsg && <div className="p-2.5 rounded-lg bg-surface-base border border-status-success/40 text-xs text-status-success">{kekMsg}</div>}
      <div className="flex items-center gap-2 p-3 rounded-lg bg-surface-base border border-border text-xs text-brand-muted">
        <Lock className="w-4 h-4 text-status-warning shrink-0" />Read-only view. Secrets are redacted server-side.
      </div>

      {!isPlatformAdmin ? (
        <ScopedRoleNotice subject="gateway runtime configuration" />
      ) : isError ? (
        isPlatformAdminForbidden(error) || (error as { status?: number } | null)?.status === 403 ? (
          <ScopedRoleNotice subject="gateway runtime configuration" />
        ) : (
          <ErrorAlert error={error} title="Failed to load runtime configuration" />
        )
      ) : isLoading ? (
        <div className="flex items-center justify-center h-48 text-brand-muted font-mono text-xs gap-2">
          <RefreshCw className="w-4 h-4 animate-spin text-accent-primary" />
          <span>Fetching sanitized gateway configuration...</span>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 text-brand-muted absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                id="config-search"
                name="configSearch"
                type="text"
                aria-label="Search gateway configuration"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search sections, keys, or values..."
                className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-surface-input border border-border-strong text-xs text-brand-body placeholder-brand-muted focus:border-accent-primary font-mono"
              />
            </div>
            <button type="button" onClick={toggleAllSections} className={btn}>
              {allCollapsed ? 'Expand All' : 'Collapse All'}
            </button>
          </div>

          <div className="flex gap-5 items-start">
            <nav
              aria-label="Configuration sections"
              className="hidden lg:block w-60 shrink-0 sticky top-16 p-3 rounded-xl bg-surface-base border border-border space-y-1 max-h-[80vh] overflow-y-auto"
            >
              <div className="text-xs font-semibold text-brand-muted px-2 pb-1">
                Sections ({sections.length})
              </div>
              {sections.map((s) => (
                <a
                  key={s.id}
                  href={`#config-section-${s.id}`}
                  onClick={() => setCollapsedIds((prev) => ({ ...prev, [s.id]: false }))}
                  className="block px-2 py-1 rounded text-xs text-brand-muted hover:text-brand-title hover:bg-surface-elevated truncate"
                >
                  {s.title}
                </a>
              ))}
            </nav>

            <div className="flex-1 min-w-0 grid grid-cols-1 lg:grid-cols-2 gap-4">
              {sections.map((s) => (
                <ConfigSectionCard
                  key={s.id}
                  id={s.id}
                  title={s.title}
                  data={s.data}
                  query={deferredQuery}
                  expanded={Boolean(deferredQuery) || !collapsedIds[s.id]}
                  onToggle={() => {
                    if (deferredQuery) return;
                    setCollapsedIds((prev) => ({ ...prev, [s.id]: !prev[s.id] }));
                  }}
                />
              ))}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmForceOpen}
        title="Force Unstaged KEK Rotation"
        description="Not all gateway replicas have verified staging for this key. Forcing rotation can cause decryption failures on unstaged pods until they restart with the new KEK. Proceed?"
        confirmLabel="Force Rotate KEK"
        busyLabel="Rotating..."
        variant="danger"
        pending={kekBusy}
        onCancel={() => setConfirmForceOpen(false)}
        onConfirm={() => void executeRotateKek()}
      />
    </div>
  );
};
