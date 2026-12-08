import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { useAuth } from '../../context/AuthContext';
import { usePermissions } from '../../hooks/usePermissions';
import { ErrorAlert, isPlatformAdminForbidden, ScopedRoleNotice } from '../../components/common/ErrorAlert';
import { Badge } from '../../components/common/Badge';
import { ConfirmDialog } from '../../components/common/ConfirmDialog';
import { INPUT_CLS, MONO_INPUT_CLS, THEAD_CLS } from '../../components/common/Modal';
import { formatMicrosAsUSD, usdStringToMicros } from '../../utils/money';
import type { GlobalModel } from '../../types';
import { Plus, Trash2, Clock, RefreshCw } from 'lucide-react';

export const CatalogueTab: React.FC<{ models: GlobalModel[] }> = ({ models }) => {
  const { adminKey, isUnlocked, sessionVersion } = useAuth();
  const { canManageCatalogue } = usePermissions();
  const queryClient = useQueryClient();

  const [provider, setProvider] = useState('openai');
  const [modelName, setModelName] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [inputUsd, setInputUsd] = useState('0');
  const [outputUsd, setOutputUsd] = useState('0');
  const [priceErr, setPriceErr] = useState<string | null>(null);
  const [provenance, setProvenance] = useState('internal-finops-contract');
  const [staleDays, setStaleDays] = useState(30);
  const [deprecatingModel, setDeprecatingModel] = useState<GlobalModel | null>(null);

  const {
    data: staleData,
    isLoading: isStaleLoading,
    isError: isStaleError,
    error: staleError,
    refetch: refetchStale,
  } = useQuery({
    queryKey: ['admin', 'catalogue-stale', sessionVersion, staleDays],
    queryFn: () => adminApi.listStaleCatalogue(adminKey, staleDays),
    enabled: isUnlocked && canManageCatalogue,
  });

  const createMutation = useMutation({
    mutationFn: (costs: { inputMicros: number; outputMicros: number }) =>
      adminApi.createCatalogueModel(adminKey, {
        provider: provider.trim(),
        model_name: modelName.trim(),
        display_name: displayName.trim() || modelName.trim(),
        input_cost_micros_per_1m: costs.inputMicros,
        output_cost_micros_per_1m: costs.outputMicros,
        pricing_status: 'custom',
        pricing_provenance_source: provenance.trim(),
      }),
    onSuccess: () => {
      setModelName('');
      setDisplayName('');
      setPriceErr(null);
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue', sessionVersion] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue-stale', sessionVersion] });
    },
  });

  const deprecateMutation = useMutation({
    mutationFn: (id: string) => adminApi.deprecateCatalogueModel(adminKey, id),
    onSuccess: () => {
      setDeprecatingModel(null);
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue', sessionVersion] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue-stale', sessionVersion] });
    },
  });

  const customModels = models.filter((m) => m.pricing_status === 'custom');

  return (
    <div className="space-y-5">
      {canManageCatalogue && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!modelName.trim() || !provenance.trim()) return;
            const inRes = usdStringToMicros(inputUsd || '0');
            const outRes = usdStringToMicros(outputUsd || '0');
            if (!inRes.ok) { setPriceErr(`Input USD / 1M: ${inRes.error}`); return; }
            if (!outRes.ok) { setPriceErr(`Output USD / 1M: ${outRes.error}`); return; }
            setPriceErr(null);
            createMutation.mutate({ inputMicros: inRes.micros, outputMicros: outRes.micros });
          }}
          className="p-4 rounded-xl bg-surface-base border border-border-subtle space-y-3"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-mono uppercase tracking-wider text-brand-title flex items-center gap-1.5">
              <Plus className="w-3.5 h-3.5 text-accent-primary" aria-hidden="true" />
              Register Custom Private Model
            </h2>
            <span className="text-[11px] text-brand-muted font-mono">POST /admin/v1/catalogue/models</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <select id="catalogue-custom-provider" name="customModelProvider" value={provider} onChange={(e) => setProvider(e.target.value)} aria-label="Custom Model Provider" className={INPUT_CLS}>
              <option value="openai">openai</option>
              <option value="anthropic">anthropic</option>
              <option value="gemini">gemini</option>
              <option value="groq">groq</option>
              <option value="openrouter">openrouter</option>
              <option value="ollama">ollama</option>
            </select>
            <input
              id="catalogue-custom-model-name"
              name="customModelName"
              type="text"
              required
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              placeholder="Model name (e.g. ft-billing-v2)"
              aria-label="Custom Model Name"
              className={MONO_INPUT_CLS}
            />
            <input
              id="catalogue-custom-display-name"
              name="customModelDisplayName"
              aria-label="Custom Model Display Name"
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Display name (optional)"
              className={INPUT_CLS}
            />
            <input
              id="catalogue-custom-input-micros"
              name="customModelInputUsd"
              type="number"
              min={0}
              step="0.0001"
              value={inputUsd}
              onChange={(e) => setInputUsd(e.target.value)}
              placeholder="Input USD / 1M (e.g. 2.50)"
              aria-label="Input USD per 1M tokens"
              className={MONO_INPUT_CLS}
            />
            <input
              id="catalogue-custom-output-micros"
              name="customModelOutputUsd"
              type="number"
              min={0}
              step="0.0001"
              value={outputUsd}
              onChange={(e) => setOutputUsd(e.target.value)}
              placeholder="Output USD / 1M (e.g. 10.00)"
              aria-label="Output USD per 1M tokens"
              className={MONO_INPUT_CLS}
            />
            <input
              id="catalogue-custom-provenance"
              name="customModelProvenance"
              type="text"
              required
              value={provenance}
              onChange={(e) => setProvenance(e.target.value)}
              placeholder="Pricing provenance source"
              aria-label="Pricing Provenance"
              className={MONO_INPUT_CLS}
            />
          </div>
          {priceErr && <ErrorAlert error={priceErr} title="Invalid pricing input" />}
          {createMutation.isError && <ErrorAlert error={createMutation.error} title="Failed to create custom catalogue model" />}
          <button
            type="submit"
            disabled={createMutation.isPending || !modelName.trim() || !provenance.trim()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent-primary text-accent-contrast text-xs font-semibold disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            {createMutation.isPending ? 'Creating...' : 'Create Custom Model'}
          </button>
        </form>
      )}

      {deprecateMutation.isError && <ErrorAlert error={deprecateMutation.error} title="Failed to deprecate model" />}

      {/* Custom Models List */}
      <div className="rounded-xl bg-surface-base border border-border-subtle overflow-hidden">
        <div className="px-4 py-2.5 border-b border-border-subtle flex items-center justify-between">
          <span className="text-xs font-mono uppercase tracking-wider text-brand-title">
            Custom Catalogue Models ({customModels.length})
          </span>
        </div>
        {customModels.length === 0 ? (
          <div className="p-4 text-xs text-brand-muted font-mono">No custom models registered yet.</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className={THEAD_CLS}>
              <tr>
                <th scope="col" className="px-3 py-2">Model ID</th>
                <th scope="col" className="px-3 py-2">Pricing (USD / 1M)</th>
                <th scope="col" className="px-3 py-2">Status</th>
                {canManageCatalogue && <th scope="col" className="px-3 py-2 text-right">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle font-mono">
              {customModels.map((m) => (
                <tr key={m.id}>
                  <td className="px-3 py-2 text-brand-title">{m.id}</td>
                  <td className="px-3 py-2 text-brand-muted" title={`in=${m.input_cost_micros_per_1m} µ$ / out=${m.output_cost_micros_per_1m} µ$`}>
                    In: {formatMicrosAsUSD(m.input_cost_micros_per_1m, 4, 6)} / Out: {formatMicrosAsUSD(m.output_cost_micros_per_1m, 4, 6)} (v{m.pricing_version})
                  </td>
                  <td className="px-3 py-2">
                    <Badge variant={m.lifecycle_status === 'deprecated' ? 'warning' : 'success'}>
                      {m.lifecycle_status || 'active'}
                    </Badge>
                  </td>
                  {canManageCatalogue && (
                    <td className="px-3 py-2 text-right">
                      {m.lifecycle_status !== 'deprecated' && (
                        <button
                          type="button"
                          onClick={() => setDeprecatingModel(m)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-surface-elevated border border-border text-status-warning hover:bg-surface-hover"
                        >
                          <Trash2 className="w-3 h-3" />Deprecate
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Stale Pricing View */}
      <div className="rounded-xl bg-surface-base border border-border-subtle overflow-hidden">
        <div className="px-4 py-2.5 border-b border-border-subtle flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-mono uppercase tracking-wider text-brand-title flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-status-warning" />
            Stale Pricing Audit ({staleData?.count ?? 0})
          </span>
          <div className="flex items-center gap-2 text-xs font-mono">
            <label htmlFor="catalogue-stale-days" className="text-brand-muted">Older than (days):</label>
            <input
              id="catalogue-stale-days"
              name="staleDays"
              type="number"
              min={1}
              value={staleDays}
              onChange={(e) => setStaleDays(Math.max(1, Number(e.target.value) || 30))}
              className="w-16 px-2 py-1 rounded bg-surface-input border border-border text-brand-title"
            />
            <button type="button" onClick={() => refetchStale()} aria-label="Refresh stale pricing audit" title="Refresh stale pricing audit" className="px-2 py-1 rounded bg-surface-elevated border border-border text-brand-title">
              <RefreshCw className={`w-3.5 h-3.5 ${isStaleLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            </button>
          </div>
        </div>
        {!canManageCatalogue ? (
          <div className="p-4">
            <ScopedRoleNotice subject="stale catalogue pricing audits" />
          </div>
        ) : isStaleError ? (
          <div className="p-4">
            {isPlatformAdminForbidden(staleError) ? (
              <ScopedRoleNotice subject="stale catalogue pricing audits" />
            ) : (
              <ErrorAlert error={staleError} title="Failed to load stale pricing audit" onRetry={() => refetchStale()} />
            )}
          </div>
        ) : isStaleLoading ? (
          <div className="p-4 text-xs text-brand-muted">Loading stale models...</div>
        ) : (staleData?.data?.length ?? 0) === 0 ? (
          <div className="p-4 text-xs text-brand-muted font-mono">No stale models older than {staleDays} days.</div>
        ) : (
          <>
            <table className="w-full text-left text-xs">
              <thead className={THEAD_CLS}>
                <tr>
                  <th scope="col" className="px-3 py-2">Model ID</th>
                  <th scope="col" className="px-3 py-2">Status</th>
                  <th scope="col" className="px-3 py-2">Effective Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle font-mono">
                {(staleData?.data || []).map((m) => (
                  <tr key={m.id}>
                    <td className="px-3 py-2 text-brand-title">{m.id}</td>
                    <td className="px-3 py-2 text-brand-muted">{m.pricing_status}</td>
                    <td className="px-3 py-2 text-status-warning">{m.pricing_effective_date || 'unset'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>

      <ConfirmDialog
        open={!!deprecatingModel}
        title="Deprecate Custom Model"
        description={`Mark custom model "${deprecatingModel?.id || ''}" as deprecated?`}
        confirmLabel="Deprecate Model"
        busyLabel="Deprecating..."
        variant="warning"
        pending={deprecateMutation.isPending}
        onCancel={() => setDeprecatingModel(null)}
        onConfirm={() => {
          if (deprecatingModel) deprecateMutation.mutate(deprecatingModel.id);
        }}
      />
    </div>
  );
};
export default CatalogueTab;
