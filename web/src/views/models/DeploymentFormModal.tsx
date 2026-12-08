import React, { useMemo, useState } from 'react';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, INPUT_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import { microsToUsdString, usdStringToMicros } from '../../utils/money';
import type { Deployment, GlobalModel, ProviderCredential } from '../../types';

const optInt = (v: string) => {
  const n = parseInt(v, 10);
  return v.trim() && !isNaN(n) ? n : undefined;
};

const parseCsv = (v: string) =>
  v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

interface DeploymentFormModalProps {
  deployGroupId: string | null;
  editingDeploy: Deployment | null;
  catalogueModels: GlobalModel[];
  credentials: ProviderCredential[];
  isPending: boolean;
  error: unknown;
  onClose: () => void;
  onCreate: (data: Partial<Deployment>) => void;
  onPatch: (payload: { id: string; data: Partial<Deployment> }) => void;
}

export const DeploymentFormModal: React.FC<DeploymentFormModalProps> = ({
  deployGroupId,
  editingDeploy,
  catalogueModels,
  credentials,
  isPending,
  error,
  onClose,
  onCreate,
  onPatch,
}) => {
  const [deployGlobalModelId, setDeployGlobalModelId] = useState(
    editingDeploy?.global_model_id || ''
  );
  const [deployCredentialId, setDeployCredentialId] = useState(editingDeploy?.credential_id || '');
  const [deployName, setDeployName] = useState(editingDeploy?.deployment_name || '');
  const [deployRegion, setDeployRegion] = useState(editingDeploy?.region || '');
  const [deployPriority, setDeployPriority] = useState(
    editingDeploy ? String(editingDeploy.priority) : '1'
  );
  const [deployWeight, setDeployWeight] = useState(
    editingDeploy ? String(editingDeploy.weight) : '100'
  );
  const [deployTags, setDeployTags] = useState((editingDeploy?.tags || []).join(', '));
  const [deployBudgetUSD, setDeployBudgetUSD] = useState(
    editingDeploy?.max_budget_micros ? microsToUsdString(editingDeploy.max_budget_micros) : ''
  );
  const [budgetErr, setBudgetErr] = useState<string | null>(null);
  const [deployBudgetPeriod, setDeployBudgetPeriod] = useState(
    editingDeploy?.budget_reset_period || ''
  );
  const [deployRpm, setDeployRpm] = useState(
    editingDeploy?.rpm_capacity ? String(editingDeploy.rpm_capacity) : ''
  );
  const [deployTpm, setDeployTpm] = useState(
    editingDeploy?.tpm_capacity ? String(editingDeploy.tpm_capacity) : ''
  );
  const [deployItpm, setDeployItpm] = useState(
    editingDeploy?.itpm_capacity ? String(editingDeploy.itpm_capacity) : ''
  );
  const [deployOtpm, setDeployOtpm] = useState(
    editingDeploy?.otpm_capacity ? String(editingDeploy.otpm_capacity) : ''
  );
  const [deployMaxParallel, setDeployMaxParallel] = useState(
    editingDeploy?.max_parallel_requests ? String(editingDeploy.max_parallel_requests) : ''
  );
  const [deployTimeoutMs, setDeployTimeoutMs] = useState(
    editingDeploy?.timeout_ms ? String(editingDeploy.timeout_ms) : ''
  );
  const [deployStatus, setDeployStatus] = useState(editingDeploy?.status || 'active');

  const suggestionModels = useMemo(() => {
    const q = deployGlobalModelId.trim().toLowerCase();
    return q
      ? catalogueModels.filter(
          (m) => m.id.toLowerCase().includes(q) || m.model_name.toLowerCase().includes(q)
        )
      : catalogueModels;
  }, [catalogueModels, deployGlobalModelId]);

  const handleSubmit = () => {
    if (!deployGroupId) return;
    const parsedTags = parseCsv(deployTags);
    const weightNum = deployWeight.trim() === '' ? 100 : Number(deployWeight);
    const safeWeight = Number.isFinite(weightNum) ? Math.max(0, Math.trunc(weightNum)) : 100;
    const prioNum = deployPriority.trim() === '' ? 0 : Number(deployPriority);
    const safePriority = Number.isFinite(prioNum) ? Math.max(0, Math.trunc(prioNum)) : 0;

    let budgetMicros: number | undefined;
    if (deployBudgetUSD.trim()) {
      const parsed = usdStringToMicros(deployBudgetUSD);
      if (!parsed.ok) {
        setBudgetErr(`Max Budget (USD): ${parsed.error}`);
        return;
      }
      budgetMicros = parsed.micros;
    }
    setBudgetErr(null);

    if (editingDeploy) {
      const patch: Partial<Deployment> = {
        deployment_name: deployName.trim(),
        region: deployRegion.trim(),
        priority: safePriority,
        weight: safeWeight,
        rpm_capacity: optInt(deployRpm) ?? 0,
        tpm_capacity: optInt(deployTpm) ?? 0,
        itpm_capacity: optInt(deployItpm) ?? 0,
        otpm_capacity: optInt(deployOtpm) ?? 0,
        max_parallel_requests: optInt(deployMaxParallel) ?? 0,
        timeout_ms: optInt(deployTimeoutMs) ?? 0,
        tags: parsedTags,
        max_budget_micros: budgetMicros ?? 0,
        status: deployStatus || 'active',
      };
      if (deployBudgetPeriod) patch.budget_reset_period = deployBudgetPeriod;
      onPatch({ id: editingDeploy.id, data: patch });
      return;
    }

    if (!deployGlobalModelId.trim()) return;
    const payload: Partial<Deployment> = {
      model_group_id: deployGroupId,
      global_model_id: deployGlobalModelId.trim(),
      priority: safePriority,
      weight: safeWeight,
      rpm_capacity: optInt(deployRpm),
      tpm_capacity: optInt(deployTpm),
      itpm_capacity: optInt(deployItpm),
      otpm_capacity: optInt(deployOtpm),
      max_parallel_requests: optInt(deployMaxParallel),
      timeout_ms: optInt(deployTimeoutMs),
    };
    if (deployCredentialId.trim()) payload.credential_id = deployCredentialId.trim();
    if (deployName.trim()) payload.deployment_name = deployName.trim();
    if (deployRegion.trim()) payload.region = deployRegion.trim();
    if (parsedTags.length > 0) payload.tags = parsedTags;
    if (budgetMicros !== undefined && budgetMicros > 0) {
      payload.max_budget_micros = budgetMicros;
    }
    if (deployBudgetPeriod) payload.budget_reset_period = deployBudgetPeriod;
    onCreate(payload);
  };

  return (
    <FormModal
      open={!!deployGroupId}
      onClose={onClose}
      title={editingDeploy ? 'Edit Deployment' : 'Add Deployment to Model Group'}
      description={
        editingDeploy
          ? 'Update deployment routing capacities, priority, weight, tags, or operational status.'
          : 'Attach an upstream global model and provider credential to this routing group.'
      }
      onSubmit={handleSubmit}
      pending={isPending}
      disabled={!editingDeploy && !deployGlobalModelId.trim()}
      submitLabel={editingDeploy ? 'Save Deployment' : 'Add Deployment'}
      busyLabel="Saving..."
    >
      {budgetErr && <ErrorAlert error={budgetErr} title="Invalid budget" />}
      {Boolean(error) && <ErrorAlert error={error} title="Failed to save deployment" />}
      {!editingDeploy && (
        <>
          <Field label="Global Model ID *">
            <input
              id="deploy-global-model-id"
              name="globalModelId"
              aria-label="Global Model ID"
              type="text"
              required
              list="catalogue-models-list"
              value={deployGlobalModelId}
              onChange={(e) => setDeployGlobalModelId(e.target.value)}
              placeholder="openai/gpt-4.1"
              className={MONO_INPUT_CLS}
            />
            <datalist id="catalogue-models-list">
              {suggestionModels.slice(0, 100).map((m) => (
                <option key={m.id} value={m.id} />
              ))}
            </datalist>
            {suggestionModels.length > 100 && (
              <p className="text-[10px] font-mono text-brand-muted mt-1">
                Showing 100 of {suggestionModels.length} matching models — type to narrow suggestions.
              </p>
            )}
          </Field>
          <Field label="Provider Credential (optional)">
            <select
              id="deploy-credential-id"
              name="credentialId"
              aria-label="Provider Credential"
              value={deployCredentialId}
              onChange={(e) => setDeployCredentialId(e.target.value)}
              className={INPUT_CLS}
            >
              <option value="">Auto-resolve org credential</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.provider})
                </option>
              ))}
            </select>
            <p className="text-[10px] font-mono text-brand-muted mt-1">
              Leave as Auto-resolve only when the organization has exactly one active credential for this model&apos;s provider.
            </p>
          </Field>
        </>
      )}
      <div className="grid grid-cols-2 gap-3">
        <Field label="Deployment Name">
          <input
            id="deploy-name"
            name="deploymentName"
            aria-label="Deployment Name"
            type="text"
            value={deployName}
            onChange={(e) => setDeployName(e.target.value)}
            placeholder="primary-us-east"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Region">
          <input
            id="deploy-region"
            name="region"
            aria-label="Region"
            type="text"
            value={deployRegion}
            onChange={(e) => setDeployRegion(e.target.value)}
            placeholder="us-east-1"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </div>
      <div className={`grid ${editingDeploy ? 'grid-cols-3' : 'grid-cols-2'} gap-3`}>
        <Field label="Priority Tier">
          <input
            id="deploy-priority"
            name="priority"
            aria-label="Priority Tier"
            type="number"
            min={0}
            value={deployPriority}
            onChange={(e) => setDeployPriority(e.target.value)}
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Weight">
          <input
            id="deploy-weight"
            name="weight"
            aria-label="Weight"
            type="number"
            min={0}
            value={deployWeight}
            onChange={(e) => setDeployWeight(e.target.value)}
            className={MONO_INPUT_CLS}
          />
        </Field>
        {editingDeploy && (
          <Field label="Status">
            <select
              id="deploy-status"
              name="status"
              aria-label="Deployment Status"
              value={deployStatus}
              onChange={(e) => setDeployStatus(e.target.value)}
              className={INPUT_CLS}
            >
              <option value="active">active</option>
              <option value="cooldown">cooldown</option>
              <option value="disabled">disabled (drained)</option>
            </select>
          </Field>
        )}
      </div>
      <div className="grid grid-cols-3 gap-2">
        <Field label="Tags (comma-sep)">
          <input
            id="deploy-tags"
            name="tags"
            aria-label="Tags"
            type="text"
            value={deployTags}
            onChange={(e) => setDeployTags(e.target.value)}
            placeholder="tier:fast, eu"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Max Budget (USD)">
          <input
            id="deploy-max-budget-usd"
            name="maxBudgetUsd"
            aria-label="Max Budget USD"
            type="number"
            min={0}
            step="0.01"
            value={deployBudgetUSD}
            onChange={(e) => setDeployBudgetUSD(e.target.value)}
            placeholder="unlimited"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Reset Period">
          <select
            id="deploy-budget-period"
            name="budgetPeriod"
            aria-label="Budget Reset Period"
            value={deployBudgetPeriod}
            onChange={(e) => setDeployBudgetPeriod(e.target.value)}
            className={INPUT_CLS}
          >
            <option value="">None</option>
            <option value="daily">daily</option>
            <option value="monthly">monthly</option>
            <option value="never">never</option>
          </select>
        </Field>
      </div>
      <div className="grid grid-cols-3 gap-2">
        <Field label="RPM Cap">
          <input
            id="deploy-rpm-cap"
            name="rpmCap"
            aria-label="RPM Cap"
            type="number"
            min={0}
            value={deployRpm}
            onChange={(e) => setDeployRpm(e.target.value)}
            placeholder="optional"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="TPM Cap">
          <input
            id="deploy-tpm-cap"
            name="tpmCap"
            aria-label="TPM Cap"
            type="number"
            min={0}
            value={deployTpm}
            onChange={(e) => setDeployTpm(e.target.value)}
            placeholder="optional"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Max Parallel">
          <input
            id="deploy-max-parallel"
            name="maxParallel"
            aria-label="Max Parallel Requests"
            type="number"
            min={0}
            value={deployMaxParallel}
            onChange={(e) => setDeployMaxParallel(e.target.value)}
            placeholder="optional"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </div>
      <div className="grid grid-cols-3 gap-2">
        <Field label="ITPM Cap">
          <input
            id="deploy-itpm-cap"
            name="itpmCap"
            aria-label="Input TPM Cap"
            type="number"
            min={0}
            value={deployItpm}
            onChange={(e) => setDeployItpm(e.target.value)}
            placeholder="optional"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="OTPM Cap">
          <input
            id="deploy-otpm-cap"
            name="otpmCap"
            aria-label="Output TPM Cap"
            type="number"
            min={0}
            value={deployOtpm}
            onChange={(e) => setDeployOtpm(e.target.value)}
            placeholder="optional"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Timeout (ms)">
          <input
            id="deploy-timeout-ms"
            name="timeoutMs"
            aria-label="Timeout in milliseconds"
            type="number"
            min={0}
            value={deployTimeoutMs}
            onChange={(e) => setDeployTimeoutMs(e.target.value)}
            placeholder="30000"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </div>
    </FormModal>
  );
};
