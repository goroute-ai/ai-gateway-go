import React, { useState } from 'react';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, INPUT_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import type { ModelGroup } from '../../types';

const optInt = (v: string) => {
  const n = parseInt(v, 10);
  return v.trim() && !isNaN(n) ? n : undefined;
};

const parseCsv = (v: string) =>
  v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

interface GroupFormModalProps {
  open: boolean;
  editingGroup: ModelGroup | null;
  activeOrgId: string;
  isPending: boolean;
  error: unknown;
  onClose: () => void;
  onSave: (payload: { id?: string | null; data: Partial<ModelGroup> }) => void;
}

export const GroupFormModal: React.FC<GroupFormModalProps> = ({
  open,
  editingGroup,
  activeOrgId,
  isPending,
  error,
  onClose,
  onSave,
}) => {
  const [groupAlias, setGroupAlias] = useState(editingGroup?.alias || '');
  const [groupDesc, setGroupDesc] = useState(editingGroup?.description || '');
  const [routingStrategy, setRoutingStrategy] = useState(
    editingGroup?.routing_strategy || 'weighted-shuffle'
  );
  const [groupMaxRetries, setGroupMaxRetries] = useState(
    editingGroup?.max_retries != null ? String(editingGroup.max_retries) : ''
  );
  const [groupCooldown, setGroupCooldown] = useState(
    editingGroup?.cooldown_seconds != null ? String(editingGroup.cooldown_seconds) : ''
  );
  const [groupFailureThreshold, setGroupFailureThreshold] = useState(
    editingGroup?.failure_threshold != null ? String(editingGroup.failure_threshold) : ''
  );
  const [groupFallbacks, setGroupFallbacks] = useState(
    (editingGroup?.fallback_group_ids || []).join(', ')
  );
  const [groupCtxFallbacks, setGroupCtxFallbacks] = useState(
    (editingGroup?.context_window_fallbacks || []).map((f) => f.target).join(', ')
  );
  const [groupPolicyFallbacks, setGroupPolicyFallbacks] = useState(
    (editingGroup?.content_policy_fallbacks || []).map((f) => f.target).join(', ')
  );
  const [groupSatFallbacks, setGroupSatFallbacks] = useState(
    (editingGroup?.saturation_fallbacks || []).map((f) => f.target).join(', ')
  );
  const [groupDropUnsupported, setGroupDropUnsupported] = useState(
    !!editingGroup?.drop_unsupported_params
  );
  const [groupDisableCooldowns, setGroupDisableCooldowns] = useState(
    !!editingGroup?.disable_cooldowns
  );

  const handleSubmit = () => {
    if (!groupAlias.trim()) return;
    const fbIds = parseCsv(groupFallbacks);
    const ctxFbs = parseCsv(groupCtxFallbacks).map((target) => ({ target }));
    const polFbs = parseCsv(groupPolicyFallbacks).map((target) => ({ target }));
    const satFbs = parseCsv(groupSatFallbacks).map((target) => ({ target }));
    const editingId = editingGroup?.id ?? null;

    onSave({
      id: editingId,
      data: {
        org_id: activeOrgId,
        alias: groupAlias.trim(),
        description: groupDesc.trim() || undefined,
        routing_strategy: routingStrategy,
        fallback_group_ids: fbIds.length > 0 ? fbIds : editingId ? [] : undefined,
        context_window_fallbacks: ctxFbs.length > 0 ? ctxFbs : editingId ? [] : undefined,
        content_policy_fallbacks: polFbs.length > 0 ? polFbs : editingId ? [] : undefined,
        saturation_fallbacks: satFbs.length > 0 ? satFbs : editingId ? [] : undefined,
        drop_unsupported_params: groupDropUnsupported,
        disable_cooldowns: groupDisableCooldowns,
        max_retries: optInt(groupMaxRetries),
        cooldown_seconds: optInt(groupCooldown),
        failure_threshold: optInt(groupFailureThreshold),
      },
    });
  };

  return (
    <FormModal
      open={open}
      onClose={onClose}
      title={editingGroup ? 'Edit Model Group Alias' : 'Create Model Group Alias'}
      onSubmit={handleSubmit}
      pending={isPending}
      disabled={!groupAlias.trim()}
      submitLabel={editingGroup ? 'Save Changes' : 'Create Model Group'}
      busyLabel="Saving..."
    >
      {Boolean(error) && <ErrorAlert error={error} title="Failed to save model group" />}
      <Field label="Alias Name *">
        <input
          id="model-group-alias"
          name="alias"
          aria-label="Alias Name"
          type="text"
          required
          value={groupAlias}
          onChange={(e) => setGroupAlias(e.target.value)}
          placeholder="fast, reasoning, coding"
          className={MONO_INPUT_CLS}
        />
      </Field>
      <Field label="Description (optional)">
        <input
          id="model-group-desc"
          name="description"
          aria-label="Description"
          type="text"
          value={groupDesc}
          onChange={(e) => setGroupDesc(e.target.value)}
          placeholder="Low-latency primary alias"
          className={INPUT_CLS}
        />
      </Field>
      <Field label="Routing Strategy">
        <select
          id="model-group-strategy"
          name="routingStrategy"
          aria-label="Routing Strategy"
          value={routingStrategy}
          onChange={(e) => setRoutingStrategy(e.target.value)}
          className={INPUT_CLS}
        >
          <option value="weighted-shuffle">weighted-shuffle (Default probabilistic)</option>
          <option value="round-robin">round-robin (Cyclic distribution)</option>
          <option value="least-busy">least-busy (Lowest in-flight concurrency)</option>
          <option value="latency-based">latency-based (EWMA latency tracker)</option>
          <option value="fastest-response">fastest-response (Hedged latency racing)</option>
          <option value="usage-based-headroom">usage-based-headroom (TPM limit protection)</option>
          <option value="lowest-cost">lowest-cost (Cheapest micro-dollar deployment)</option>
        </select>
      </Field>
      <div className="grid grid-cols-3 gap-2">
        <Field label="Max Retries">
          <input
            id="model-group-max-retries"
            name="maxRetries"
            aria-label="Max Retries"
            type="number"
            min={0}
            value={groupMaxRetries}
            onChange={(e) => setGroupMaxRetries(e.target.value)}
            placeholder="2"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Cooldown (s)">
          <input
            id="model-group-cooldown"
            name="cooldownSeconds"
            aria-label="Cooldown in seconds"
            type="number"
            min={0}
            value={groupCooldown}
            onChange={(e) => setGroupCooldown(e.target.value)}
            placeholder="30"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Failure Threshold">
          <input
            id="model-group-failure-threshold"
            name="failureThreshold"
            aria-label="Failure Threshold"
            type="number"
            min={0}
            value={groupFailureThreshold}
            onChange={(e) => setGroupFailureThreshold(e.target.value)}
            placeholder="3"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </div>
      <Field label="Fallback Group IDs (comma-separated)">
        <input
          id="model-group-fallbacks"
          name="fallbacks"
          aria-label="Fallback Group IDs"
          type="text"
          value={groupFallbacks}
          onChange={(e) => setGroupFallbacks(e.target.value)}
          placeholder="reasoning, backup-fast"
          className={MONO_INPUT_CLS}
        />
      </Field>
      <div className="grid grid-cols-3 gap-2">
        <Field label="Context Window Fallbacks">
          <input
            id="model-group-ctx-fallbacks"
            name="contextWindowFallbacks"
            aria-label="Context Window Fallbacks"
            type="text"
            value={groupCtxFallbacks}
            onChange={(e) => setGroupCtxFallbacks(e.target.value)}
            placeholder="long-context"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Content Policy Fallbacks">
          <input
            id="model-group-policy-fallbacks"
            name="contentPolicyFallbacks"
            aria-label="Content Policy Fallbacks"
            type="text"
            value={groupPolicyFallbacks}
            onChange={(e) => setGroupPolicyFallbacks(e.target.value)}
            placeholder="safe-fallback"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Saturation Fallbacks">
          <input
            id="model-group-sat-fallbacks"
            name="saturationFallbacks"
            aria-label="Saturation Fallbacks"
            type="text"
            value={groupSatFallbacks}
            onChange={(e) => setGroupSatFallbacks(e.target.value)}
            placeholder="overflow-pool"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </div>
      <div className="flex flex-wrap gap-4 pt-1 text-xs text-brand-body">
        <label htmlFor="model-group-drop-unsupported" className="flex items-center gap-1.5">
          <input
            id="model-group-drop-unsupported"
            name="dropUnsupportedParams"
            type="checkbox"
            checked={groupDropUnsupported}
            onChange={(e) => setGroupDropUnsupported(e.target.checked)}
          />
          Drop Unsupported Params
        </label>
        <label htmlFor="model-group-disable-cooldowns" className="flex items-center gap-1.5">
          <input
            id="model-group-disable-cooldowns"
            name="disableCooldowns"
            type="checkbox"
            checked={groupDisableCooldowns}
            onChange={(e) => setGroupDisableCooldowns(e.target.checked)}
          />
          Disable Cooldowns
        </label>
      </div>
    </FormModal>
  );
};
