import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { useAuth } from '../../context/AuthContext';
import { usePermissions } from '../../hooks/usePermissions';
import { Badge } from '../../components/common/Badge';
import { FormModal, Field, INPUT_CLS, MONO_INPUT_CLS, BTN_PRIMARY } from '../../components/common/Modal';
import { ConfirmDialog } from '../../components/common/ConfirmDialog';
import { TempBudgetModal } from '../../components/common/TempBudgetModal';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { ProgressMeter } from '../../ui/ProgressMeter';
import { formatUSD, microsToUsdInput } from '../../utils/budget';
import { parseOptionalUsdToMicros, usdStringToMicros } from '../../utils/money';
import { fromLocalDatetimeInput, toLocalDatetimeInput } from '../../utils/datetime';
import type { QuotaPolicy, QuotaScopeType, BudgetWindowLimit, BudgetWindowType, BudgetResetPeriod, VirtualKey } from '../../types';
import { Plus, Trash2, Pencil, Zap, Clock, Layers } from 'lucide-react';

const SCOPES: QuotaScopeType[] = [
  'model_per_key', 'model_per_team', 'model_per_org', 'model_per_project', 'model_per_user', 'model_per_end_user',
  'org', 'team', 'team_member', 'project', 'user', 'key', 'end_user', 'tag', 'model_access_group', 'agent_session', 'mcp_server',
];
const WINDOWS: BudgetWindowType[] = ['daily', 'weekly', 'monthly', 'rolling_24h'];
const card = 'bg-surface-base border border-border-subtle rounded-lg p-4 space-y-3';
const tbl = 'w-full text-left text-xs font-mono';
const thead = 'bg-surface-elevated/60 text-brand-muted uppercase text-xs border-b border-border-subtle';
const th = 'px-3 py-2';

export const QuotasTab: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { canWriteOrg } = usePermissions();
  const qc = useQueryClient();
  const [scopeFilter, setScopeFilter] = useState('');
  const [modelFilter, setModelFilter] = useState('');
  const [quotaModal, setQuotaModal] = useState(false);
  const [qf, setQf] = useState<Record<string, any>>({ scope_type: 'model_per_key', model_pattern: '*', reset: 'monthly', active: true });
  const setQ = (k: string, v: any) => setQf((p) => ({ ...p, [k]: v }));
  const [bwModal, setBwModal] = useState(false);
  const [bf, setBf] = useState<Record<string, any>>({ scope_type: 'key', window_type: 'daily' });
  const setB = (k: string, v: any) => setBf((p) => ({ ...p, [k]: v }));
  const [boostKey, setBoostKey] = useState<VirtualKey | null>(null);
  const [deletingQuota, setDeletingQuota] = useState<QuotaPolicy | null>(null);
  const [quotaFormErr, setQuotaFormErr] = useState<string | null>(null);
  const [bwFormErr, setBwFormErr] = useState<string | null>(null);

  const quotasQ = useQuery({
    queryKey: ['admin', 'quotas', sessionVersion, activeOrgId, scopeFilter, modelFilter],
    queryFn: () => adminApi.listQuotas(adminKey, { org_id: activeOrgId || undefined, scope_type: scopeFilter || undefined, model_pattern: modelFilter.trim() || undefined }),
    enabled: isUnlocked,
  });
  const windowsQ = useQuery({
    queryKey: ['admin', 'budget-windows', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listBudgetWindows(adminKey, { org_id: activeOrgId || undefined }),
    enabled: isUnlocked,
  });
  const keysQ = useQuery({
    queryKey: ['admin', 'keys', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listKeys(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });

  const upsertQuotaMut = useMutation({
    mutationFn: (p: Partial<QuotaPolicy>) => adminApi.upsertQuota(adminKey, p),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['admin', 'quotas', sessionVersion] }); setQuotaModal(false); },
  });
  const deleteQuotaMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteQuota(adminKey, id, activeOrgId || undefined),
    onSuccess: () => {
      setDeletingQuota(null);
      qc.invalidateQueries({ queryKey: ['admin', 'quotas', sessionVersion] });
    },
  });
  const upsertWindowMut = useMutation({
    mutationFn: (p: Partial<BudgetWindowLimit>) => adminApi.upsertBudgetWindow(adminKey, p),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['admin', 'budget-windows', sessionVersion] }); setBwModal(false); },
  });

  const openQuota = (p?: QuotaPolicy) => {
    upsertQuotaMut.reset();
    setQuotaFormErr(null);
    setQf({
      id: p?.id || '', scope_type: p?.scope_type || 'model_per_key', scope_id: p?.scope_id || '', model_pattern: p?.model_pattern || '*',
      rpm: p?.rpm_limit ? String(p.rpm_limit) : '', tpm: p?.tpm_limit ? String(p.tpm_limit) : '',
      itpm: p?.itpm_limit ? String(p.itpm_limit) : '', otpm: p?.otpm_limit ? String(p.otpm_limit) : '',
      tpd: p?.tpd_limit ? String(p.tpd_limit) : '', rpd: p?.rpd_limit ? String(p.rpd_limit) : '', conc: p?.max_concurrent ? String(p.max_concurrent) : '',
      budget: microsToUsdInput(p?.max_budget_micros), reset: p?.budget_reset_period || 'monthly',
      iter: p?.max_iterations ? String(p.max_iterations) : '', ttl: p?.window_ttl_sec ? String(p.window_ttl_sec) : '', active: p ? p.is_active : true,
    });
    setQuotaModal(true);
  };

  const openWindow = (w?: BudgetWindowLimit) => {
    upsertWindowMut.reset();
    setBwFormErr(null);
    setBf({
      id: w?.id || '', scope_type: w?.scope_type || 'key', scope_id: w?.scope_id || '',
      window_type: w?.window_type || 'daily', budget: microsToUsdInput(w?.max_budget_micros),
      reset_at: toLocalDatetimeInput(w?.window_reset_at),
    });
    setBwModal(true);
  };

  const quotas = quotasQ.data?.data || [];
  const windows = windowsQ.data?.data || [];
  const keys = (keysQ.data?.data || []).filter((k) => k.is_active);
  const num = (v: any) => parseInt(v, 10) || 0;

  return (
    <div className="space-y-6">
      <div className={card}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2"><Layers className="w-4 h-4 text-accent-primary" aria-hidden="true" />Per-Model &amp; Multi-Dimensional Quotas (ITPM / OTPM / TPD)</h2>
          <div className="flex flex-wrap items-center gap-2">
            <select id="quotas-scope-filter" name="scopeFilter" aria-label="Filter quotas by scope" value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)} className="bg-surface-input border border-border-subtle text-brand-body text-xs rounded px-2 py-1 font-mono">
              <option value="">All scopes</option>
              {SCOPES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <input id="quotas-model-filter" name="modelFilter" aria-label="Filter quotas by model" value={modelFilter} onChange={(e) => setModelFilter(e.target.value)} placeholder="Model..." className="bg-surface-input border border-border-subtle text-brand-body text-xs rounded px-2 py-1 font-mono w-28" />
            {canWriteOrg && <button type="button" onClick={() => openQuota()} className={`${BTN_PRIMARY} flex items-center gap-1`}><Plus className="w-3.5 h-3.5" aria-hidden="true" />Upsert Quota</button>}
          </div>
        </div>
        {quotasQ.isError && <ErrorAlert error={quotasQ.error} title="Failed to load quotas" />}
        {deleteQuotaMut.isError && <ErrorAlert error={deleteQuotaMut.error} title="Failed to delete quota" />}
        <div className="overflow-x-auto">
          <table className={tbl}>
            <thead className={thead}><tr>{(canWriteOrg ? ['Scope', 'Model', 'RPM / TPM / RPD', 'ITPM / OTPM / TPD', 'Budget', 'Status', 'Actions'] : ['Scope', 'Model', 'RPM / TPM / RPD', 'ITPM / OTPM / TPD', 'Budget', 'Status']).map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-border-subtle">
              {quotasQ.isLoading ? <tr><td colSpan={canWriteOrg ? 7 : 6} className="px-3 py-5 text-center text-brand-muted">Loading...</td></tr>
                : quotas.length === 0 ? <tr><td colSpan={canWriteOrg ? 7 : 6} className="px-3 py-5 text-center text-brand-muted">No quota policies.</td></tr>
                : quotas.map((q) => (
                  <tr key={q.id}>
                    <td className={th}><Badge variant="info" size="sm">{q.scope_type}</Badge><div className="text-brand-title">{q.scope_id}</div></td>
                    <td className={`${th} text-accent-primary`}>{q.model_pattern || '*'}</td>
                    <td className={th}>RPM:{q.rpm_limit || '∞'} TPM:{q.tpm_limit || '∞'} RPD:{q.rpd_limit || '∞'}</td>
                    <td className={th}>I:{q.itpm_limit || '∞'} O:{q.otpm_limit || '∞'} D:{q.tpd_limit || '∞'}</td>
                    <td className={`${th} tabular-nums space-y-1`}>
                      <div>{q.max_budget_micros > 0 ? `${formatUSD(q.spent_micros)} / ${formatUSD(q.max_budget_micros)}` : '∞'}</div>
                      {q.max_budget_micros > 0 && (
                        <ProgressMeter spentMicros={q.spent_micros} capMicros={q.max_budget_micros} label={`Quota budget for ${q.scope_id}`} className="max-w-[120px]" />
                      )}
                    </td>
                    <td className={th}><Badge variant={q.is_active ? 'success' : 'danger'} size="sm">{q.is_active ? 'Active' : 'Off'}</Badge></td>
                    {canWriteOrg && (
                      <td className={`${th} space-x-1`}>
                        <button type="button" onClick={() => openQuota(q)} aria-label="Edit quota policy" title="Edit quota policy" className="p-1 text-brand-muted hover:text-brand-title"><Pencil className="w-3.5 h-3.5" /></button>
                        <button type="button" onClick={() => setDeletingQuota(q)} aria-label="Delete quota policy" title="Delete quota policy" className="p-1 text-brand-muted hover:text-status-danger"><Trash2 className="w-3.5 h-3.5" /></button>
                      </td>
                    )}
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className={card}>
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2"><Clock className="w-4 h-4 text-accent-primary" aria-hidden="true" />Multi-Window Budgets (Daily, Weekly, Monthly, Rolling 24h)</h2>
          {canWriteOrg && <button type="button" onClick={() => openWindow()} className={`${BTN_PRIMARY} flex items-center gap-1`}><Plus className="w-3.5 h-3.5" aria-hidden="true" />Upsert Window</button>}
        </div>
        {windowsQ.isError && <ErrorAlert error={windowsQ.error} title="Failed to load windows" />}
        <div className="overflow-x-auto">
          <table className={tbl}>
            <thead className={thead}><tr>{(canWriteOrg ? ['Scope', 'Window', 'Spent / Cap', 'Reset At', 'Actions'] : ['Scope', 'Window', 'Spent / Cap', 'Reset At']).map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-border-subtle">
              {windows.length === 0 ? <tr><td colSpan={canWriteOrg ? 5 : 4} className="px-3 py-4 text-center text-brand-muted">No budget windows configured.</td></tr>
                : windows.map((w) => (
                  <tr key={w.id}>
                    <td className={th}><Badge variant="info" size="sm">{w.scope_type}</Badge> {w.scope_id}</td>
                    <td className={th}><Badge variant="primary" size="sm">{w.window_type}</Badge></td>
                    <td className={`${th} tabular-nums space-y-1`}>
                      <div>{formatUSD(w.spent_micros)} / {formatUSD(w.max_budget_micros)}</div>
                      {w.max_budget_micros > 0 && (
                        <ProgressMeter spentMicros={w.spent_micros} capMicros={w.max_budget_micros} label={`${w.window_type} budget for ${w.scope_id}`} className="max-w-[120px]" />
                      )}
                    </td>
                    <td className={`${th} text-brand-muted`}>{w.window_reset_at ? new Date(w.window_reset_at).toLocaleString() : 'Rolling'}</td>
                    {canWriteOrg && <td className={th}><button type="button" onClick={() => openWindow(w)} aria-label={`Edit ${w.window_type} budget window for ${w.scope_id}`} title="Edit budget window" className="p-1 text-brand-muted hover:text-brand-title"><Pencil className="w-3.5 h-3.5" aria-hidden="true" /></button></td>}
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className={card}>
        <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2"><Zap className="w-4 h-4 text-accent-primary" aria-hidden="true" />Temporary Key Budget Boosts</h2>
        <div className="overflow-x-auto">
          <table className={tbl}>
            <thead className={thead}><tr>{(canWriteOrg ? ['Key', 'Base Cap', 'Active Boost', 'Action'] : ['Key', 'Base Cap', 'Active Boost']).map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-border-subtle">
              {keys.length === 0 ? <tr><td colSpan={canWriteOrg ? 4 : 3} className="px-3 py-4 text-center text-brand-muted">No active keys in {activeOrgId}.</td></tr>
                : keys.map((k) => {
                  const active = !!k.temp_budget_increase_micros && k.temp_budget_increase_micros > 0 && !!k.temp_budget_expires_at && new Date(k.temp_budget_expires_at).getTime() > Date.now();
                  return (
                    <tr key={k.id}>
                      <td className={th}>{k.name} ({k.key_prefix})</td>
                      <td className={th}>{k.max_budget_micros ? formatUSD(k.max_budget_micros) : 'Unlimited'}</td>
                      <td className={th}>{active ? <Badge variant="success" size="sm">+{formatUSD(k.temp_budget_increase_micros)} until {new Date(k.temp_budget_expires_at!).toLocaleString()}</Badge> : 'None'}</td>
                      {canWriteOrg && <td className={th}><button type="button" onClick={() => setBoostKey(k)} className="px-2 py-1 rounded bg-surface-elevated border border-border-subtle text-accent-primary text-xs">Set Boost</button></td>}
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>
      </div>

      <FormModal
        open={quotaModal}
        onClose={() => setQuotaModal(false)}
        title={qf.id ? 'Edit Quota Policy' : 'Upsert Quota Policy'}
        maxWidth="lg"
        onSubmit={() => {
          let maxBudgetMicros = 0;
          try {
            maxBudgetMicros = parseOptionalUsdToMicros(qf.budget || '') ?? 0;
          } catch (err: unknown) {
            setQuotaFormErr(err instanceof Error ? err.message : 'Invalid USD budget');
            return;
          }
          setQuotaFormErr(null);
          upsertQuotaMut.mutate({
            ...(qf.id ? { id: qf.id } : {}), org_id: activeOrgId, scope_type: qf.scope_type, scope_id: (qf.scope_id || '').trim(),
            model_pattern: (qf.model_pattern || '').trim() || '*', rpm_limit: num(qf.rpm), tpm_limit: num(qf.tpm),
            itpm_limit: num(qf.itpm), otpm_limit: num(qf.otpm), tpd_limit: num(qf.tpd), rpd_limit: num(qf.rpd), max_concurrent: num(qf.conc),
            max_budget_micros: maxBudgetMicros, budget_reset_period: qf.reset as BudgetResetPeriod,
            max_iterations: num(qf.iter), window_ttl_sec: num(qf.ttl), is_active: !!qf.active,
          });
        }}
        pending={upsertQuotaMut.isPending}
      >
        {quotaFormErr && <ErrorAlert error={quotaFormErr} title="Invalid budget" />}
        {upsertQuotaMut.isError && <ErrorAlert error={upsertQuotaMut.error} title="Save failed" />}
        <div className="grid grid-cols-3 gap-2">
          <Field label="Scope Type"><select id="quota-scope-type" name="scopeType" aria-label="Scope Type" value={qf.scope_type} onChange={(e) => setQ('scope_type', e.target.value)} className={INPUT_CLS}>{SCOPES.map((s) => <option key={s} value={s}>{s}</option>)}</select></Field>
          <Field label="Scope ID *"><input id="quota-scope-id" name="scopeId" aria-label="Scope ID" required value={qf.scope_id || ''} onChange={(e) => setQ('scope_id', e.target.value)} placeholder={activeOrgId} className={MONO_INPUT_CLS} /></Field>
          <Field label="Model Pattern"><input id="quota-model-pattern" name="modelPattern" aria-label="Model Pattern" value={qf.model_pattern || ''} onChange={(e) => setQ('model_pattern', e.target.value)} placeholder="*" className={MONO_INPUT_CLS} /></Field>
        </div>
        <div className="grid grid-cols-3 gap-2">
          {[['RPM', 'rpm'], ['TPM', 'tpm'], ['RPD', 'rpd'], ['ITPM', 'itpm'], ['OTPM', 'otpm'], ['TPD', 'tpd']].map(([l, k]) => (
            <Field key={k} label={l}><input id={`quota-limit-${k}`} name={k} aria-label={l} type="number" min="0" value={qf[k] || ''} onChange={(e) => setQ(k, e.target.value)} className={MONO_INPUT_CLS} /></Field>
          ))}
        </div>
        <div className="grid grid-cols-5 gap-2">
          <Field label="Conc"><input id="quota-max-conc" name="maxConcurrent" aria-label="Max Concurrent Requests" type="number" min="0" value={qf.conc || ''} onChange={(e) => setQ('conc', e.target.value)} className={MONO_INPUT_CLS} /></Field>
          <Field label="Budget ($)"><input id="quota-budget-usd" name="budgetUsd" aria-label="Budget USD" type="number" step="0.01" min="0" value={qf.budget || ''} onChange={(e) => setQ('budget', e.target.value)} className={MONO_INPUT_CLS} /></Field>
          <Field label="Reset"><select id="quota-budget-reset" name="budgetReset" aria-label="Budget Reset Period" value={qf.reset} onChange={(e) => setQ('reset', e.target.value)} className={INPUT_CLS}><option value="daily">daily</option><option value="monthly">monthly</option><option value="never">never</option></select></Field>
          <Field label="Max Iter"><input id="quota-max-iter" name="maxIterations" aria-label="Max Iterations" type="number" min="0" value={qf.iter || ''} onChange={(e) => setQ('iter', e.target.value)} className={MONO_INPUT_CLS} /></Field>
          <Field label="TTL (s)"><input id="quota-window-ttl" name="windowTtlSec" aria-label="Window TTL seconds" type="number" min="0" value={qf.ttl || ''} onChange={(e) => setQ('ttl', e.target.value)} className={MONO_INPUT_CLS} /></Field>
        </div>
        <label htmlFor="quota-is-active" className="flex items-center gap-2 text-xs text-brand-body"><input id="quota-is-active" name="isActive" type="checkbox" checked={!!qf.active} onChange={(e) => setQ('active', e.target.checked)} />Active</label>
      </FormModal>

      <FormModal
        open={bwModal}
        onClose={() => setBwModal(false)}
        title={bf.id ? 'Edit Budget Window' : 'Upsert Budget Window'}
        onSubmit={() => {
          const parsed = usdStringToMicros(bf.budget || '');
          if (!parsed.ok) {
            setBwFormErr(`Max Budget ($): ${parsed.error}`);
            return;
          }
          setBwFormErr(null);
          const resetIso = fromLocalDatetimeInput(bf.reset_at);
          upsertWindowMut.mutate({
            ...(bf.id ? { id: bf.id } : {}), org_id: activeOrgId, scope_type: bf.scope_type, scope_id: (bf.scope_id || '').trim(),
            window_type: bf.window_type, max_budget_micros: parsed.micros,
            ...(resetIso ? { window_reset_at: resetIso } : {}),
          });
        }}
        pending={upsertWindowMut.isPending}
      >
        {bwFormErr && <ErrorAlert error={bwFormErr} title="Invalid budget" />}
        {upsertWindowMut.isError && <ErrorAlert error={upsertWindowMut.error} title="Save failed" />}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Scope Type"><select id="budget-window-scope-type" name="bwScopeType" aria-label="Scope Type" value={bf.scope_type} onChange={(e) => setB('scope_type', e.target.value)} className={INPUT_CLS}>{SCOPES.map((s) => <option key={s} value={s}>{s}</option>)}</select></Field>
          <Field label="Scope ID *"><input id="budget-window-scope-id" name="bwScopeId" aria-label="Scope ID" required value={bf.scope_id || ''} onChange={(e) => setB('scope_id', e.target.value)} className={MONO_INPUT_CLS} /></Field>
          <Field label="Window"><select id="budget-window-type" name="bwWindowType" aria-label="Window Type" value={bf.window_type} onChange={(e) => setB('window_type', e.target.value)} className={INPUT_CLS}>{WINDOWS.map((w) => <option key={w} value={w}>{w}</option>)}</select></Field>
          <Field label="Max Budget ($) *"><input id="budget-window-budget-usd" name="bwBudgetUsd" aria-label="Max Budget USD" required type="number" step="0.01" min="0" value={bf.budget || ''} onChange={(e) => setB('budget', e.target.value)} className={MONO_INPUT_CLS} /></Field>
        </div>
        <Field label="Reset At"><input id="budget-window-reset-at" name="bwResetAt" aria-label="Reset At" type="datetime-local" value={bf.reset_at || ''} onChange={(e) => setB('reset_at', e.target.value)} className={MONO_INPUT_CLS} /></Field>
      </FormModal>

      <TempBudgetModal target={boostKey} onClose={() => setBoostKey(null)} />

      <ConfirmDialog
        open={!!deletingQuota}
        title="Delete Quota Policy"
        description={`Delete quota policy for ${deletingQuota?.scope_type || ''} (${deletingQuota?.scope_id || ''})?`}
        confirmLabel="Delete Quota"
        busyLabel="Deleting..."
        pending={deleteQuotaMut.isPending}
        onCancel={() => setDeletingQuota(null)}
        onConfirm={() => {
          if (deletingQuota) deleteQuotaMut.mutate(deletingQuota.id);
        }}
      />
    </div>
  );
};
