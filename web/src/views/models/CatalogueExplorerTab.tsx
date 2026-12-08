import React, { useMemo } from 'react';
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
  const filteredModels = useMemo(() => {
    return models.filter((m) => {
      const matchSearch =
        !searchQuery ||
        m.model_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        m.display_name?.toLowerCase().includes(searchQuery.toLowerCase()) ||
        m.id.toLowerCase().includes(searchQuery.toLowerCase());
      const matchProv = !providerFilter || m.provider === providerFilter;
      return matchSearch && matchProv;
    });
  }, [models, searchQuery, providerFilter]);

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
          <table className="w-full text-left text-xs">
            <thead className={THEAD_CLS}>
              <tr>
                <th scope="col" className="px-6 py-3">Model</th>
                <th scope="col" className="px-6 py-3">Provider</th>
                <th scope="col" className="px-6 py-3">Pricing (Per 1M Tokens)</th>
                <th scope="col" className="px-6 py-3">Capabilities</th>
                <th scope="col" className="px-6 py-3">Pricing Provenance</th>
                <th scope="col" className="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/40">
              {isLoading ? (
                <tr>
                  <td colSpan={6} className="px-6 py-8 text-center text-brand-muted">
                    Loading model catalogue...
                  </td>
                </tr>
              ) : filteredModels.length > 0 ? (
                filteredModels.slice(0, 100).map((m) => {
                  const inputUSD = (m.input_cost_micros_per_1m / 1_000_000).toFixed(4);
                  const outputUSD = (m.output_cost_micros_per_1m / 1_000_000).toFixed(4);

                  return (
                    <tr key={m.id} className="hover:bg-surface-hover/30 transition-colors">
                      <td className="px-6 py-3 font-medium text-brand-title">
                        <div>{m.display_name || m.model_name}</div>
                        <div className="text-[10px] font-mono text-brand-muted">
                          {m.id}
                          {m.max_input_tokens ? ` · ${(m.max_input_tokens / 1000).toFixed(0)}k ctx` : ''}
                        </div>
                      </td>
                      <td className="px-6 py-3">
                        <Badge variant="provider" provider={m.provider} size="sm">
                          {m.provider}
                        </Badge>
                      </td>
                      <td className="px-6 py-3 font-mono text-xs">
                        <div className="text-brand-title font-semibold">
                          In: ${inputUSD} / Out: ${outputUSD}
                        </div>
                        <div className="text-[10px] text-brand-muted">
                          Cache: ${(m.cached_input_cost_micros_per_1m / 1_000_000).toFixed(4)}
                          {(m.reasoning_cost_micros_per_1m ?? 0) > 0 && (
                            <> · Reason: ${((m.reasoning_cost_micros_per_1m ?? 0) / 1_000_000).toFixed(4)}</>
                          )}
                        </div>
                      </td>
                      <td className="px-6 py-3">
                        <div className="flex flex-wrap gap-1 max-w-xs text-[10px]">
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
                      <td className="px-6 py-3 font-mono text-[11px] text-brand-muted">
                        <div>{m.pricing_status || 'unverified'}</div>
                        <div className="text-[9px] text-brand-muted truncate max-w-[120px]">
                          {m.pricing_provenance_source || 'default'}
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
                })
              ) : (
                <tr>
                  <td colSpan={6} className="px-6 py-8 text-center text-brand-muted">
                    No models found matching search query. Click &quot;Import All Models&quot; to load catalogue.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {filteredModels.length > 100 && (
          <div className="px-6 py-2 border-t border-border-subtle text-[11px] font-mono text-brand-muted">
            Showing 100 of {filteredModels.length} matching models — refine search or provider filter to narrow results.
          </div>
        )}
      </div>
    </div>
  );
};
