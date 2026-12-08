import React, { useDeferredValue, useMemo } from 'react';
import { Badge } from '../../components/common/Badge';
import { THEAD_CLS } from '../../components/common/Modal';
import { isPlatformAdminForbidden, ScopedRoleNotice } from '../../components/common/ErrorAlert';
import type { GlobalModel } from '../../types';
import { Clock, DollarSign, Search } from 'lucide-react';

interface CatalogueExplorerTabProps {
  models: GlobalModel[];
  isLoading: boolean;
  isError: boolean;
  error: unknown;
  searchQuery: string;
  providerFilter: string;
  canManageCatalogue: boolean;
  onSearchChange: (q: string) => void;
  onProviderFilterChange: (prov: string) => void;
  onViewHistory: (m: GlobalModel) => void;
  onEditPricing: (m: GlobalModel) => void;
}

export const CatalogueExplorerTab: React.FC<CatalogueExplorerTabProps> = ({
  models,
  isLoading,
  isError,
  error,
  searchQuery,
  providerFilter,
  canManageCatalogue,
  onSearchChange,
  onProviderFilterChange,
  onViewHistory,
  onEditPricing,
}) => {
  const deferredSearch = useDeferredValue(searchQuery);
  const filteredModels = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return models.filter((m) => {
      const matchSearch =
        !q ||
        m.model_name.toLowerCase().includes(q) ||
        m.display_name?.toLowerCase().includes(q) ||
        m.id.toLowerCase().includes(q);
      const matchProv = !providerFilter || m.provider === providerFilter;
      return matchSearch && matchProv;
    });
  }, [models, deferredSearch, providerFilter]);

  if (isError && isPlatformAdminForbidden(error)) {
    return <ScopedRoleNotice subject="the global model catalogue" />;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 text-brand-muted absolute left-3 top-2.5" />
          <input
            id="catalogue-search-models"
            name="catalogueSearch"
            aria-label="Search models by name, alias or display label"
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search models by name, alias or display label..."
            className="w-full bg-surface-input border border-border-strong rounded-lg pl-9 pr-3 py-1.5 text-xs text-brand-body placeholder-brand-muted focus:border-accent-primary"
          />
        </div>

        <select
          id="catalogue-provider-filter"
          name="catalogueProviderFilter"
          aria-label="Filter models by provider"
          value={providerFilter}
          onChange={(e) => onProviderFilterChange(e.target.value)}
          className="bg-surface-input border border-border-strong rounded-lg px-3 py-1.5 text-xs text-brand-body focus:border-accent-primary"
        >
          <option value="">All Providers</option>
          <option value="openai">OpenAI</option>
          <option value="anthropic">Anthropic</option>
          <option value="groq">Groq</option>
          <option value="openrouter">OpenRouter</option>
          <option value="ollama">Ollama</option>
          <option value="gemini">Google Gemini</option>
        </select>
      </div>

      <div className="rounded-xl border border-border-subtle bg-surface-base/90 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-meta tabular-nums">
            <thead className={THEAD_CLS}>
              <tr>
                <th scope="col" className="px-6 py-3">Model</th>
                <th scope="col" className="px-6 py-3">Provider</th>
                <th scope="col" className="px-6 py-3">Pricing (USD / 1M Tokens)</th>
                <th scope="col" className="px-6 py-3">Capabilities</th>
                <th scope="col" className="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/40">
              {isLoading ? (
                <tr>
                  <td colSpan={5} className="px-6 py-8 text-center text-brand-muted">
                    Loading model catalogue...
                  </td>
                </tr>
              ) : filteredModels.length > 0 ? (
                (() => {
                  const visibleModels = filteredModels.slice(0, 100);
                  const maxCtxLog = Math.max(
                    1,
                    ...visibleModels.map((item) => Math.log10(Math.max(1000, item.max_input_tokens || 1000)))
                  );
                  const maxCost = Math.max(
                    1,
                    ...visibleModels.map((item) => Math.max(item.input_cost_micros_per_1m, item.output_cost_micros_per_1m))
                  );
                  return visibleModels.map((m) => {
                  const inputUSD = (m.input_cost_micros_per_1m / 1_000_000).toFixed(4);
                  const outputUSD = (m.output_cost_micros_per_1m / 1_000_000).toFixed(4);
                  const ctxPct = m.max_input_tokens
                    ? Math.min(100, Math.round((Math.log10(Math.max(1000, m.max_input_tokens)) / maxCtxLog) * 100))
                    : 0;
                  const inPct = Math.min(100, Math.round((m.input_cost_micros_per_1m / maxCost) * 100));
                  const outPct = Math.min(100, Math.round((m.output_cost_micros_per_1m / maxCost) * 100));

                  return (
                    <tr key={m.id} className="hover:bg-surface-hover/30 transition-colors">
                      <td className="px-6 py-3 font-medium text-brand-title">
                        <div>{m.display_name || m.model_name}</div>
                        <div className="text-xs font-mono text-brand-muted">
                          {m.id}
                          {m.max_input_tokens ? ` · ${(m.max_input_tokens / 1000).toFixed(0)}k ctx` : ''}
                        </div>
                        {ctxPct > 0 && (
                          <svg viewBox="0 0 100 4" preserveAspectRatio="none" className="w-20 h-1.5 block mt-1 rounded-full bg-surface-elevated overflow-hidden" aria-hidden="true">
                            <rect width={ctxPct} height={4} className="text-chart-3" fill="currentColor" />
                          </svg>
                        )}
                      </td>
                      <td className="px-6 py-3">
                        <Badge variant="provider" provider={m.provider} size="sm">
                          {m.provider}
                        </Badge>
                      </td>
                      <td
                        className="px-6 py-3 font-mono text-xs"
                        title={`Pricing status: ${m.pricing_status || 'unverified'} · Source: ${m.pricing_provenance_source || 'default'}`}
                      >
                        <div className="text-brand-title font-semibold">
                          In: ${inputUSD} / Out: ${outputUSD}
                        </div>
                        <svg viewBox="0 0 100 6" preserveAspectRatio="none" className="w-28 h-1.5 block mt-1 mb-1" aria-hidden="true">
                          <rect x={0} y={0} width={100} height={2.5} rx={1} className="text-surface-elevated" fill="currentColor" />
                          <rect x={0} y={0} width={inPct} height={2.5} rx={1} className="text-chart-1" fill="currentColor" />
                          <rect x={0} y={3.5} width={100} height={2.5} rx={1} className="text-surface-elevated" fill="currentColor" />
                          <rect x={0} y={3.5} width={outPct} height={2.5} rx={1} className="text-chart-2" fill="currentColor" />
                        </svg>
                        <div className="text-xs text-brand-muted">
                          Cache: ${(m.cached_input_cost_micros_per_1m / 1_000_000).toFixed(4)}
                          {(m.reasoning_cost_micros_per_1m ?? 0) > 0 && (
                            <> · Reason: ${((m.reasoning_cost_micros_per_1m ?? 0) / 1_000_000).toFixed(4)}</>
                          )}
                          {' · '}{m.pricing_status || 'unverified'}
                        </div>
                      </td>
                      <td className="px-6 py-3">
                        <div className="flex flex-wrap gap-1 max-w-xs text-xs">
                          {(m.capabilities?.tools === 'supported' || m.supports_tools) && (
                            <span className="px-1.5 py-0.5 rounded border status-success">tools</span>
                          )}
                          {(m.capabilities?.streaming === 'supported' || m.supports_streaming) && (
                            <span className="px-1.5 py-0.5 rounded border status-info">stream</span>
                          )}
                          {(m.capabilities?.vision === 'supported' || m.supports_vision) && (
                            <span className="px-1.5 py-0.5 rounded border status-indigo">vision</span>
                          )}
                          {(m.capabilities?.reasoning === 'supported' || m.supports_reasoning) && (
                            <span className="px-1.5 py-0.5 rounded border status-warning">reasoning</span>
                          )}
                        </div>
                      </td>
                      <td className="px-6 py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onViewHistory(m)}
                            className="text-brand-muted hover:text-accent-primary p-1.5 rounded hover:bg-surface-elevated transition-colors"
                            aria-label={`View pricing history for ${m.display_name || m.model_name}`}
                            title="View pricing history"
                          >
                            <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                          {canManageCatalogue && (
                            <button
                              type="button"
                              onClick={() => onEditPricing(m)}
                              className="text-brand-muted hover:text-accent-primary p-1.5 rounded hover:bg-surface-elevated transition-colors"
                              aria-label={`Update pricing for ${m.display_name || m.model_name}`}
                              title="Update model pricing rates"
                            >
                              <DollarSign className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                  });
                })()
              ) : (
                <tr>
                  <td colSpan={5} className="px-6 py-8 text-center text-brand-muted">
                    No models found matching search query. Click &quot;Import All Models&quot; to load catalogue.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {filteredModels.length > 100 && (
          <div className="px-6 py-2 border-t border-border-subtle text-xs font-mono text-brand-muted">
            Showing 100 of {filteredModels.length} matching models — refine search or provider filter to narrow results.
          </div>
        )}
      </div>
    </div>
  );
};
