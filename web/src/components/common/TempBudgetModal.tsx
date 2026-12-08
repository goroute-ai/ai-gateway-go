import React, { useState, useEffect } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { useAuth } from '../../context/AuthContext';
import { FormModal, Field, INPUT_CLS, MONO_INPUT_CLS } from './Modal';
import { ErrorAlert } from './ErrorAlert';
import { microsToUsdInput } from '../../utils/budget';
import { usdStringToMicros } from '../../utils/money';
import { fromLocalDatetimeInput, toLocalDatetimeInput } from '../../utils/datetime';
import type { VirtualKey } from '../../types';

export const TempBudgetModal: React.FC<{
  target: VirtualKey | null;
  onClose: () => void;
}> = ({ target, onClose }) => {
  const { adminKey, activeOrgId, sessionVersion } = useAuth();
  const qc = useQueryClient();
  const [usd, setUsd] = useState('');
  const [mode, setMode] = useState<'ttl' | 'date'>('ttl');
  const [ttl, setTtl] = useState('3600');
  const [expiresAt, setExpiresAt] = useState('');
  const [validationErr, setValidationErr] = useState<string | null>(null);

  const mut = useMutation({
    mutationFn: (body: Parameters<typeof adminApi.setKeyTempBudget>[2]) =>
      adminApi.setKeyTempBudget(adminKey, target!.id, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'keys', sessionVersion] });
      onClose();
    },
  });

  useEffect(() => {
    if (target) {
      mut.reset();
      setValidationErr(null);
      setUsd(microsToUsdInput(target.temp_budget_increase_micros));
      const hasExistingExpiry =
        !!target.temp_budget_expires_at &&
        new Date(target.temp_budget_expires_at).getTime() > Date.now();
      setMode(hasExistingExpiry ? 'date' : 'ttl');
      setTtl('3600');
      setExpiresAt(hasExistingExpiry ? toLocalDatetimeInput(target.temp_budget_expires_at) : '');
    }
  }, [target]);

  const submit = () => {
    if (!target) return;
    const parsed = usdStringToMicros(usd);
    if (!parsed.ok) {
      setValidationErr(`Boost Amount (USD): ${parsed.error}`);
      return;
    }
    setValidationErr(null);
    const micros = parsed.micros;
    const body: Parameters<typeof adminApi.setKeyTempBudget>[2] = {
      org_id: activeOrgId,
      temp_budget_increase_micros: micros,
    };
    if (micros > 0) {
      if (mode === 'ttl') body.ttl_seconds = Math.max(1, parseInt(ttl, 10) || 3600);
      else {
        const iso = fromLocalDatetimeInput(expiresAt);
        if (!iso) {
          setValidationErr('Select a valid expiration timestamp.');
          return;
        }
        body.temp_budget_expires_at = iso;
      }
    }
    mut.mutate(body);
  };

  const parsedPreview = usdStringToMicros(usd);

  return (
    <FormModal
      open={!!target}
      onClose={onClose}
      title={`Temp Budget Boost: ${target?.name || ''}`}
      description="Temporarily raise this key's budget limit in USD (enter 0 to clear an active boost)."
      onSubmit={submit}
      pending={mut.isPending}
      disabled={!usd.trim() || (mode === 'date' && parsedPreview.ok && parsedPreview.micros > 0 && !fromLocalDatetimeInput(expiresAt))}
      submitLabel="Apply Boost"
      busyLabel="Applying..."
    >
      {validationErr && <ErrorAlert error={validationErr} title="Invalid temporary budget" />}
      {mut.isError && <ErrorAlert error={mut.error} title="Failed to apply temporary budget" />}
      <Field label="Boost Amount (USD, 0 = clear)">
        <input id="temp-budget-usd" name="boostAmountUsd" aria-label="Boost Amount (USD, 0 = clear)" required type="number" step="0.01" min="0" value={usd} onChange={(e) => setUsd(e.target.value)} className={MONO_INPUT_CLS} />
      </Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Expiry Mode">
          <select id="temp-budget-expiry-mode" name="expiryMode" aria-label="Expiry Mode" value={mode} onChange={(e) => setMode(e.target.value as 'ttl' | 'date')} className={INPUT_CLS}>
            <option value="ttl">TTL (seconds)</option>
            <option value="date">Exact timestamp</option>
          </select>
        </Field>
        {mode === 'ttl' ? (
          <Field label="TTL (seconds)"><input id="temp-budget-ttl" name="ttlSeconds" aria-label="TTL (seconds)" type="number" min="1" value={ttl} onChange={(e) => setTtl(e.target.value)} className={MONO_INPUT_CLS} /></Field>
        ) : (
          <Field label="Expires At"><input id="temp-budget-expires-at" name="expiresAt" aria-label="Expires At" type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} className={MONO_INPUT_CLS} /></Field>
        )}
      </div>
    </FormModal>
  );
};
