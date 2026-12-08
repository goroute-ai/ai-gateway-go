import React, { useState, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, MONO_INPUT_CLS, Modal } from '../../components/common/Modal';
import { formatMicrosAsUSD, microsToUsdString, usdStringToMicros } from '../../utils/money';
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
  const [inputCostUSD, setInputCostUSD] = useState('');
  const [outputCostUSD, setOutputCostUSD] = useState('');
  const [cachedInputUSD, setCachedInputUSD] = useState('');
  const [reasoningCostUSD, setReasoningCostUSD] = useState('');
  const [validationErr, setValidationErr] = useState<string | null>(null);

  useEffect(() => {
    setValidationErr(null);
    if (selectedModel) {
      setInputCostUSD(microsToUsdString(selectedModel.input_cost_micros_per_1m));
      setOutputCostUSD(microsToUsdString(selectedModel.output_cost_micros_per_1m));
      setCachedInputUSD(microsToUsdString(selectedModel.cached_input_cost_micros_per_1m));
      setReasoningCostUSD(microsToUsdString(selectedModel.reasoning_cost_micros_per_1m ?? 0));
    }
  }, [selectedModel]);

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
    const inRes = usdStringToMicros(inputCostUSD || '0');
    const outRes = usdStringToMicros(outputCostUSD || '0');
    const cacheRes = usdStringToMicros(cachedInputUSD || '0');
    const reasonRes = usdStringToMicros(reasoningCostUSD || '0');
    const bad = [inRes, outRes, cacheRes, reasonRes].find((r) => !r.ok);
    if (bad && !bad.ok) {
      setValidationErr(bad.error);
      return;
    }
    setValidationErr(null);
    onSavePricing({
      global_model_id: selectedModel.id,
      input_cost_micros_per_1m: inRes.ok ? inRes.micros : 0,
      output_cost_micros_per_1m: outRes.ok ? outRes.micros : 0,
      cached_input_cost_micros_per_1m: cacheRes.ok ? cacheRes.micros : 0,
      reasoning_cost_micros_per_1m: reasonRes.ok ? reasonRes.micros : 0,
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
        submitLabel="Save Pricing"
        busyLabel="Updating..."
      >
        {validationErr && <ErrorAlert error={validationErr} title="Invalid pricing rate" />}
        {Boolean(pricingError) && <ErrorAlert error={pricingError} title="Failed to update pricing" />}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Input USD / 1M">
            <input
              id="pricing-input-usd"
              name="inputCostUsd"
              aria-label="Input USD per 1M tokens"
              type="number"
              min="0"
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
              min="0"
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
              min="0"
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
              min="0"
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
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-surface-elevated/60 text-brand-muted uppercase text-xs border-b border-border-subtle">
                  <tr>
                    <th scope="col" className="px-3 py-2">Ver</th>
                    <th scope="col" className="px-3 py-2">In / Out / Cached / Reason (1M)</th>
                    <th scope="col" className="px-3 py-2">Status</th>
                    <th scope="col" className="px-3 py-2">Changed By</th>
                    <th scope="col" className="px-3 py-2">Effective</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle/40 tabular-nums">
                  {[...(historyData?.data || [])]
                    .sort((a, b) => b.pricing_version - a.pricing_version)
                    .map((h, idx, arr) => {
                      const prev = arr[idx + 1];
                      const inDelta =
                        prev && prev.input_cost_micros_per_1m > 0
                          ? Math.round(
                              ((h.input_cost_micros_per_1m - prev.input_cost_micros_per_1m) /
                                prev.input_cost_micros_per_1m) *
                                100
                            )
                          : null;
                      return (
                        <tr key={h.id}>
                          <td className="px-3 py-2 text-accent-primary">v{h.pricing_version}</td>
                          <td className="px-3 py-2 text-brand-body">
                            <span>
                              {formatMicrosAsUSD(h.input_cost_micros_per_1m, 4, 4)} /{' '}
                              {formatMicrosAsUSD(h.output_cost_micros_per_1m, 4, 4)} /{' '}
                              {formatMicrosAsUSD(h.cached_input_cost_micros_per_1m, 4, 4)} /{' '}
                              {formatMicrosAsUSD(h.reasoning_cost_micros_per_1m ?? 0, 4, 4)}
                            </span>
                            {inDelta !== null && inDelta !== 0 && (
                              <span
                                className={`ml-2 px-1.5 py-0.5 rounded border text-xs ${
                                  inDelta > 0 ? 'status-warning' : 'status-success'
                                }`}
                              >
                                {inDelta > 0 ? `+${inDelta}%` : `${inDelta}%`}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-2 text-brand-body">{h.pricing_status || '-'}</td>
                          <td className="px-3 py-2 text-brand-muted">{h.changed_by}</td>
                          <td className="px-3 py-2 text-brand-muted">
                            {new Date(h.effective_from).toLocaleString()}
                          </td>
                        </tr>
                      );
                    })}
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
