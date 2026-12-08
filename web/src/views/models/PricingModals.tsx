import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, MONO_INPUT_CLS, Modal } from '../../components/common/Modal';
import type { GlobalModel } from '../../types';

interface PricingModalsProps {
  adminKey: string;
  isUnlocked: boolean;
  sessionVersion: number;
  selectedModel: GlobalModel | null;
  historyModel: GlobalModel | null;
  isSavingPricing: boolean;
  pricingError: unknown;
  onClosePricing: () => void;
  onCloseHistory: () => void;
  onSavePricing: (payload: Record<string, unknown>) => void;
}

export const PricingModals: React.FC<PricingModalsProps> = ({
  adminKey,
  isUnlocked,
  sessionVersion,
  selectedModel,
  historyModel,
  isSavingPricing,
  pricingError,
  onClosePricing,
  onCloseHistory,
  onSavePricing,
}) => {
  const [syncedModel, setSyncedModel] = useState<GlobalModel | null>(null);
  const [inputCostUSD, setInputCostUSD] = useState('');
  const [outputCostUSD, setOutputCostUSD] = useState('');
  const [cachedInputUSD, setCachedInputUSD] = useState('');
  const [reasoningCostUSD, setReasoningCostUSD] = useState('');

  if (selectedModel !== syncedModel) {
    setSyncedModel(selectedModel);
    if (selectedModel) {
      setInputCostUSD((selectedModel.input_cost_micros_per_1m / 1_000_000).toString());
      setOutputCostUSD((selectedModel.output_cost_micros_per_1m / 1_000_000).toString());
      setCachedInputUSD((selectedModel.cached_input_cost_micros_per_1m / 1_000_000).toString());
      setReasoningCostUSD(((selectedModel.reasoning_cost_micros_per_1m ?? 0) / 1_000_000).toString());
    }
  }

  const {
    data: historyData,
    isLoading: isHistLoading,
    isError: isHistError,
    error: histError,
  } = useQuery({
    queryKey: ['admin', 'pricing-history', sessionVersion, historyModel?.id],
    queryFn: () => adminApi.listPricingHistory(adminKey, historyModel!.id),
    enabled: isUnlocked && !!historyModel,
  });

  const handleSavePricing = () => {
    if (!selectedModel) return;
    onSavePricing({
      global_model_id: selectedModel.id,
      input_cost_micros_per_1m: Math.round(parseFloat(inputCostUSD || '0') * 1_000_000),
      output_cost_micros_per_1m: Math.round(parseFloat(outputCostUSD || '0') * 1_000_000),
      cached_input_cost_micros_per_1m: Math.round(parseFloat(cachedInputUSD || '0') * 1_000_000),
      reasoning_cost_micros_per_1m: Math.round(parseFloat(reasoningCostUSD || '0') * 1_000_000),
      pricing_status: 'verified',
      pricing_provenance_source: 'ui-admin-audit',
      pricing_effective_date: new Date().toISOString(),
    });
  };

  return (
    <>
      <FormModal
        open={!!selectedModel}
        onClose={onClosePricing}
        title={`Update Pricing: ${selectedModel?.display_name || selectedModel?.model_name}`}
        description="Updates integer micro-dollar pricing rates ($1.00 = 1,000,000 µ$) and appends an immutable provenance audit record."
        onSubmit={handleSavePricing}
        pending={isSavingPricing}
        submitLabel={isSavingPricing ? 'Updating...' : 'Save Pricing'}
      >
        {Boolean(pricingError) && <ErrorAlert error={pricingError} title="Failed to update pricing" />}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Input USD / 1M">
            <input
              id="pricing-input-usd"
              name="inputCostUsd"
              aria-label="Input USD per 1M tokens"
              type="number"
              step="0.0001"
              required
              value={inputCostUSD}
              onChange={(e) => setInputCostUSD(e.target.value)}
              className={MONO_INPUT_CLS}
            />
          </Field>
          <Field label="Output USD / 1M">
            <input
              id="pricing-output-usd"
              name="outputCostUsd"
              aria-label="Output USD per 1M tokens"
              type="number"
              step="0.0001"
              required
              value={outputCostUSD}
              onChange={(e) => setOutputCostUSD(e.target.value)}
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Cached Input USD / 1M">
            <input
              id="pricing-cached-input-usd"
              name="cachedInputUsd"
              aria-label="Cached Input USD per 1M tokens"
              type="number"
              step="0.0001"
              value={cachedInputUSD}
              onChange={(e) => setCachedInputUSD(e.target.value)}
              className={MONO_INPUT_CLS}
            />
          </Field>
          <Field label="Reasoning USD / 1M">
            <input
              id="pricing-reasoning-usd"
              name="reasoningCostUsd"
              aria-label="Reasoning USD per 1M tokens"
              type="number"
              step="0.0001"
              value={reasoningCostUSD}
              onChange={(e) => setReasoningCostUSD(e.target.value)}
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
      </FormModal>

      <Modal
        isOpen={!!historyModel}
        onClose={onCloseHistory}
        title={`Pricing History: ${historyModel?.display_name || historyModel?.model_name}`}
        maxWidth="xl"
      >
        <div className="space-y-3 text-xs">
          {isHistError && <ErrorAlert error={histError} title="Failed to load pricing history" />}
          {isHistLoading ? (
            <div className="py-6 text-center text-brand-muted font-mono">
              Loading pricing audit trail...
            </div>
          ) : (historyData?.data || []).length > 0 ? (
            <div className="overflow-x-auto border border-border-subtle rounded-lg">
              <table className="w-full text-left text-[11px] font-mono">
                <thead className="bg-surface-elevated/60 text-brand-muted uppercase text-[10px] border-b border-border-subtle">
                  <tr>
                    <th className="px-3 py-2">Ver</th>
                    <th className="px-3 py-2">In / Out / Cached / Reason (1M)</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Changed By</th>
                    <th className="px-3 py-2">Effective</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle/40">
                  {(historyData?.data || []).map((h) => (
                    <tr key={h.id}>
                      <td className="px-3 py-2 text-accent-primary">v{h.pricing_version}</td>
                      <td className="px-3 py-2 text-brand-body">
                        ${(h.input_cost_micros_per_1m / 1e6).toFixed(4)} / $
                        {(h.output_cost_micros_per_1m / 1e6).toFixed(4)} / $
                        {(h.cached_input_cost_micros_per_1m / 1e6).toFixed(4)} / $
                        {((h.reasoning_cost_micros_per_1m ?? 0) / 1e6).toFixed(4)}
                      </td>
                      <td className="px-3 py-2 text-brand-body">{h.pricing_status || '-'}</td>
                      <td className="px-3 py-2 text-brand-muted">{h.changed_by}</td>
                      <td className="px-3 py-2 text-brand-muted">
                        {new Date(h.effective_from).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-6 text-center text-brand-muted font-mono">
              No pricing history entries recorded.
            </div>
          )}
        </div>
      </Modal>
    </>
  );
};
