import React, { useState } from 'react';
import { adminApi } from '../../api/admin';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, INPUT_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import { usdStringToMicros } from '../../utils/money';

interface A2aModalsProps {
  activeOrgId: string;
  showAgentModal: boolean;
  onCloseAgentModal: () => void;
  onCreateAgent: (payload: Parameters<typeof adminApi.createA2AAgent>[1]) => void;
  isCreatingAgent: boolean;
  createAgentError: unknown;
  showPushModal: boolean;
  onClosePushModal: () => void;
  onSavePushConfig: (payload: Parameters<typeof adminApi.setA2APushConfig>[1]) => void;
  isSavingPushConfig: boolean;
  savePushConfigError: unknown;
}

export const A2aModals: React.FC<A2aModalsProps> = ({
  activeOrgId,
  showAgentModal,
  onCloseAgentModal,
  onCreateAgent,
  isCreatingAgent,
  createAgentError,
  showPushModal,
  onClosePushModal,
  onSavePushConfig,
  isSavingPushConfig,
  savePushConfigError,
}) => {
  const [agentName, setAgentName] = useState('');
  const [agentSlug, setAgentSlug] = useState('');
  const [agentEndpoint, setAgentEndpoint] = useState('');
  const [agentCardUrl, setAgentCardUrl] = useState('');
  const [agentVisibility, setAgentVisibility] = useState('key_strict');
  const [agentAuthType, setAgentAuthType] = useState('none');
  const [agentAuthSecret, setAgentAuthSecret] = useState('');
  const [agentMaxIter, setAgentMaxIter] = useState('50');
  const [agentMaxBudgetUsd, setAgentMaxBudgetUsd] = useState('');
  const [agentBudgetErr, setAgentBudgetErr] = useState<string | null>(null);
  const [agentIsPublic, setAgentIsPublic] = useState(false);

  const [prevShowAgentModal, setPrevShowAgentModal] = useState(showAgentModal);
  const [prevShowPushModal, setPrevShowPushModal] = useState(showPushModal);
  const [pushTaskId, setPushTaskId] = useState('');
  const [pushTargetUrl, setPushTargetUrl] = useState('');
  const [pushAuthToken, setPushAuthToken] = useState('');

  if (showAgentModal !== prevShowAgentModal) {
    setPrevShowAgentModal(showAgentModal);
    if (showAgentModal) {
      setAgentName('');
      setAgentSlug('');
      setAgentEndpoint('');
      setAgentCardUrl('');
      setAgentVisibility('key_strict');
      setAgentAuthType('none');
      setAgentAuthSecret('');
      setAgentMaxIter('50');
      setAgentMaxBudgetUsd('');
      setAgentBudgetErr(null);
      setAgentIsPublic(false);
    }
  }

  if (showPushModal !== prevShowPushModal) {
    setPrevShowPushModal(showPushModal);
    if (showPushModal) {
      setPushTaskId('');
      setPushTargetUrl('');
      setPushAuthToken('');
    }
  }

  return (
    <>
      <FormModal
        open={showAgentModal}
        onClose={onCloseAgentModal}
        title="Register A2A Mesh Agent"
        description="Register an Agent-to-Agent protocol endpoint with task isolation, iteration caps, and budget controls."
        maxWidth="lg"
        onSubmit={() => {
          if (!agentName.trim() || !agentSlug.trim() || !agentEndpoint.trim()) return;
          const maxIter = parseInt(agentMaxIter, 10);
          let maxBudgetMicros: number | undefined;
          if (agentMaxBudgetUsd.trim()) {
            const parsed = usdStringToMicros(agentMaxBudgetUsd);
            if (!parsed.ok) {
              setAgentBudgetErr(`Max Task Budget (USD): ${parsed.error}`);
              return;
            }
            if (parsed.micros > 0) maxBudgetMicros = parsed.micros;
          }
          setAgentBudgetErr(null);
          onCreateAgent({
            org_id: activeOrgId || undefined,
            name: agentName.trim(),
            slug: agentSlug.trim(),
            endpoint_url: agentEndpoint.trim(),
            agent_card_url: agentCardUrl.trim() || undefined,
            task_visibility_mode: agentVisibility,
            auth_type: agentAuthType,
            auth_secret: agentAuthType !== 'none' ? agentAuthSecret.trim() || undefined : undefined,
            max_task_iterations: !isNaN(maxIter) && maxIter > 0 ? maxIter : 50,
            max_task_budget_micros: maxBudgetMicros,
            is_public: agentIsPublic,
          });
        }}
        pending={isCreatingAgent}
        disabled={!agentName.trim() || !agentSlug.trim() || !agentEndpoint.trim()}
        submitLabel="Register Agent"
        busyLabel="Registering..."
      >
        {agentBudgetErr && <ErrorAlert error={agentBudgetErr} title="Invalid budget" />}
        {Boolean(createAgentError) && (
          <ErrorAlert error={createAgentError} title="Failed to register A2A agent" />
        )}
        <input id="a2a-agent-username" name="username" type="text" autoComplete="username" value={agentSlug || 'a2a-agent'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
        <div className="grid grid-cols-2 gap-3">
          <Field label="Agent Name *">
            <input
              id="a2a-agent-name"
              name="agentName"
              aria-label="Agent Name"
              type="text"
              required
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
              placeholder="Incident Triage Agent"
              className={INPUT_CLS}
            />
          </Field>
          <Field label="Mesh Slug *">
            <input
              id="a2a-agent-slug"
              name="agentSlug"
              aria-label="Mesh Slug"
              type="text"
              required
              value={agentSlug}
              onChange={(e) => setAgentSlug(e.target.value)}
              placeholder="incident-triage"
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
        <Field label="Endpoint URL *">
          <input
            id="a2a-agent-endpoint"
            name="agentEndpoint"
            aria-label="Endpoint URL"
            type="text"
            required
            value={agentEndpoint}
            onChange={(e) => setAgentEndpoint(e.target.value)}
            placeholder="https://agent.internal.example.com/a2a"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Agent Card URL (Optional)">
          <input
            id="a2a-agent-card-url"
            name="agentCardUrl"
            aria-label="Agent Card URL"
            type="text"
            value={agentCardUrl}
            onChange={(e) => setAgentCardUrl(e.target.value)}
            placeholder="https://agent.internal.example.com/.well-known/agent-card.json"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Task Visibility">
            <select
              id="a2a-agent-visibility"
              name="agentVisibility"
              aria-label="Task Visibility"
              value={agentVisibility}
              onChange={(e) => setAgentVisibility(e.target.value)}
              className={INPUT_CLS}
            >
              {['key_strict', 'user_strict', 'team', 'org_admin'].map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Upstream Auth">
            <select
              id="a2a-agent-auth-type"
              name="agentAuthType"
              aria-label="Upstream Auth"
              value={agentAuthType}
              onChange={(e) => setAgentAuthType(e.target.value)}
              className={INPUT_CLS}
            >
              {['none', 'static', 'vault_jwt'].map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </Field>
        </div>
        {agentAuthType !== 'none' && (
          <Field label="Auth Secret (Vault Encrypted)">
            <input
              id="a2a-agent-auth-secret"
              name="agentAuthSecret"
              aria-label="Auth Secret"
              autoComplete="new-password"
              type="password"
              value={agentAuthSecret}
              onChange={(e) => setAgentAuthSecret(e.target.value)}
              placeholder="Upstream agent secret..."
              className={MONO_INPUT_CLS}
            />
          </Field>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Max Task Iterations">
            <input
              id="a2a-agent-max-iter"
              name="agentMaxIter"
              aria-label="Max Task Iterations"
              type="number"
              min={1}
              value={agentMaxIter}
              onChange={(e) => setAgentMaxIter(e.target.value)}
              className={MONO_INPUT_CLS}
            />
          </Field>
          <Field label="Max Task Budget (USD, optional)">
            <input
              id="a2a-agent-max-budget-micros"
              name="agentMaxBudgetUsd"
              aria-label="Max Task Budget USD"
              type="number"
              min={0}
              step="0.01"
              value={agentMaxBudgetUsd}
              onChange={(e) => setAgentMaxBudgetUsd(e.target.value)}
              placeholder="1.00"
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
        <label htmlFor="a2a-agent-is-public" className="flex items-center gap-2 text-xs text-brand-body cursor-pointer">
          <input
            id="a2a-agent-is-public"
            name="agentIsPublic"
            type="checkbox"
            checked={agentIsPublic}
            onChange={(e) => setAgentIsPublic(e.target.checked)}
          />
          Expose publicly on unauthenticated{' '}
          <code className="font-mono text-[11px]">/.well-known/agent-card.json</code>
        </label>
      </FormModal>

      <FormModal
        open={showPushModal}
        onClose={onClosePushModal}
        title="Configure A2A Push Notification Webhook"
        description="Register a webhook URL to receive asynchronous A2A task state updates."
        onSubmit={() => {
          if (!pushTaskId.trim() || !pushTargetUrl.trim()) return;
          onSavePushConfig({
            task_id: pushTaskId.trim(),
            target_url: pushTargetUrl.trim(),
            auth_token: pushAuthToken.trim() || undefined,
          });
        }}
        pending={isSavingPushConfig}
        disabled={!pushTaskId.trim() || !pushTargetUrl.trim()}
        submitLabel="Save Webhook"
        busyLabel="Saving..."
      >
        {Boolean(savePushConfigError) && (
          <ErrorAlert error={savePushConfigError} title="Failed to configure push webhook" />
        )}
        <input id="a2a-push-username" name="username" type="text" autoComplete="username" value={pushTaskId || 'a2a-webhook'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
        <Field label="A2A Task ID *">
          <input
            id="a2a-push-task-id"
            name="pushTaskId"
            aria-label="A2A Task ID"
            type="text"
            required
            value={pushTaskId}
            onChange={(e) => setPushTaskId(e.target.value)}
            placeholder="task_..."
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Webhook Target URL *">
          <input
            id="a2a-push-target-url"
            name="pushTargetUrl"
            aria-label="Webhook Target URL"
            type="text"
            required
            value={pushTargetUrl}
            onChange={(e) => setPushTargetUrl(e.target.value)}
            placeholder="https://callbacks.internal.example.com/a2a/webhook"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Webhook Auth Token (Vault Encrypted, optional)">
          <input
            id="a2a-push-auth-token"
            name="pushAuthToken"
            aria-label="Webhook Auth Token"
            autoComplete="new-password"
            type="password"
            value={pushAuthToken}
            onChange={(e) => setPushAuthToken(e.target.value)}
            placeholder="Bearer secret..."
            className={MONO_INPUT_CLS}
          />
        </Field>
      </FormModal>
    </>
  );
};
