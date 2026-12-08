import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Settings, ShieldCheck, RefreshCw, Lock } from 'lucide-react';
import { adminApi } from '../api/admin';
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
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border status-warning font-mono text-[10px]">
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
    return (
      <div className="flex flex-wrap gap-1 justify-end">
        {value.map((item, idx) => (
          <span
            key={idx}
            className="px-1.5 py-0.5 rounded bg-surface-elevated border border-border text-[10px] font-mono text-brand-body break-all"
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
          <div key={k} className="flex items-start justify-between gap-3 text-[11px]">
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

const ConfigSectionCard: React.FC<{ id: string; title: string; data: any }> = ({ id, title, data }) => {
  const isArr = Array.isArray(data);
  const entries: [string, unknown][] = isArr
    ? data.map((m, i) => [m?.model_name ? String(m.model_name) : `#${i + 1}`, m])
    : data
      ? Object.entries(data)
      : [];

  return (
    <div id={`config-section-${id}`} className="bg-surface-base border border-border rounded-xl p-4 space-y-3">
      <div className="flex items-center justify-between border-b border-border pb-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-accent-primary" aria-hidden="true" />
          <h2 className="text-xs font-bold text-brand-title">{title}</h2>
        </div>
        <Badge variant="neutral">{entries.length} {isArr ? 'items' : 'keys'}</Badge>
      </div>
      {entries.length === 0 ? (
        <div className="text-xs text-brand-muted font-mono py-3 text-center">No fields configured.</div>
      ) : (
        <div className="divide-y divide-border/50">
          {entries.map(([key, val]) => {
            const nested = val !== null && typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0;
            return (
              <div key={key} className={`py-2 text-xs ${nested ? 'flex flex-col gap-1' : 'flex items-start justify-between gap-4'}`}>
                <span className="text-brand-muted font-mono text-[11px] shrink-0">{formatKey(key)}</span>
                <div className={nested ? 'w-full' : 'text-right'}><ConfigValue value={val} /></div>
              </div>
            );
          })}
        </div>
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
    queryKey: ['admin', 'config', sessionVersion],
    queryFn: () => adminApi.getConfig(adminKey),
    enabled: isUnlocked && isPlatformAdmin,
    staleTime: 30000,
  });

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

  const sections = SECTIONS.map(([id, title]) => ({
    id, title,
    data: id === 'rate_limit' ? config?.rate_limit ?? config?.rate_limits : id === 'router' ? config?.router ?? config?.routing : config?.[id],
  }));

  return (
    <div className="max-w-7xl mx-auto space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-brand-title flex items-center gap-2">
            <Settings className="w-5 h-5 text-accent-primary" aria-hidden="true" />Gateway Configuration
          </h1>
          <p className="text-xs text-brand-muted">Snapshot from <code className="font-mono text-accent-primary">/admin/v1/config</code></p>
        </div>
        <div className="flex items-center gap-2">
          {canRotateKEK && (
            <button type="button" onClick={() => setKekOpen((v) => !v)} className={btn}><Lock className="w-3.5 h-3.5" />Rotate KEK</button>
          )}
          {isPlatformAdmin && (
            <button type="button" onClick={() => refetch()} disabled={isFetching} className={btn}><RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />Refresh</button>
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
            <div className="p-2.5 rounded bg-surface-elevated border border-border-subtle font-mono text-[11px] space-y-1">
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
          <label htmlFor="config-force-unstaged" className="flex items-center gap-2 text-[11px] text-brand-muted cursor-pointer select-none">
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
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {sections.map((s) => <ConfigSectionCard key={s.id} id={s.id} title={s.title} data={s.data} />)}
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
