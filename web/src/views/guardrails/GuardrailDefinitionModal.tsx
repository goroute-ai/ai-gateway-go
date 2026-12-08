import React from 'react';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import {
  BTN_CANCEL,
  BTN_PRIMARY,
  Field,
  INPUT_CLS,
  MONO_INPUT_CLS,
  Modal,
} from '../../components/common/Modal';
import { GuardrailDefinition, GuardrailHook } from '../../types';

const HOOK_OPTIONS: GuardrailHook[] = ['pre_call', 'post_call', 'logging_only'];

export interface WebhookFormState {
  id?: string;
  name: string;
  provider: string;
  event_hooks: GuardrailHook[];
  enabled: boolean;
  timeout_ms: number;
  fail_open: boolean;
  precedence: number;
  url: string;
  model: string;
  secretToken: string;
}

export const emptyWebhookForm = (): WebhookFormState => ({
  name: '',
  provider: 'generic_http',
  event_hooks: ['pre_call'],
  enabled: true,
  timeout_ms: 2000,
  fail_open: false,
  precedence: 10,
  url: '',
  model: 'omni-moderation-latest',
  secretToken: '',
});

interface GuardrailDefinitionModalProps {
  isOpen: boolean;
  editingDef: GuardrailDefinition | null;
  form: WebhookFormState;
  formErr: string;
  isPending: boolean;
  onClose: () => void;
  onChange: React.Dispatch<React.SetStateAction<WebhookFormState>>;
  onError: (msg: string) => void;
  onSubmit: (state: WebhookFormState) => void;
}

export const GuardrailDefinitionModal: React.FC<GuardrailDefinitionModalProps> = ({
  isOpen,
  editingDef,
  form,
  formErr,
  isPending,
  onClose,
  onChange,
  onError,
  onSubmit,
}) => {
  const toggleHook = (hook: GuardrailHook) => {
    onChange((prev) => {
      const exists = prev.event_hooks.includes(hook);
      const next = exists
        ? prev.event_hooks.filter((h) => h !== hook)
        : [...prev.event_hooks, hook];
      return { ...prev, event_hooks: next.length > 0 ? next : ['pre_call'] };
    });
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={editingDef ? `Edit Guardrail: ${editingDef.name}` : 'Create External Guardrail'}
      description="All outbound webhook calls enforce GoRoute's SSRF network security policy and encrypt auth secrets via Vault."
      size="lg"
      closeOnBackdrop={false}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!form.name.trim()) {
            onError('Name is required');
            return;
          }
          if (form.provider === 'generic_http' && !form.url.trim()) {
            onError('Webhook URL is required for generic_http');
            return;
          }
          onSubmit(form);
        }}
        className="space-y-4"
      >
        {formErr && <ErrorAlert error={formErr} />}
        <input id="guardrail-def-username" name="username" type="text" autoComplete="username" value={form.name || 'guardrail-webhook'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Field label="Name">
            <input
              id="guardrail-def-name"
              name="name"
              aria-label="Guardrail Name"
              type="text"
              value={form.name}
              onChange={(e) => onChange({ ...form, name: e.target.value })}
              placeholder="e.g. corp-dlp-webhook"
              className={INPUT_CLS}
              required
            />
          </Field>

          <Field label="Provider">
            {form.provider !== 'generic_http' && form.provider !== 'openai_moderation' ? (
              <input
                id="guardrail-def-provider"
                name="provider"
                aria-label="Guardrail Provider"
                type="text"
                value={form.provider}
                readOnly
                className={MONO_INPUT_CLS}
              />
            ) : (
              <select
                id="guardrail-def-provider"
                name="provider"
                aria-label="Guardrail Provider"
                value={form.provider}
                onChange={(e) =>
                  onChange({
                    ...form,
                    provider: e.target.value,
                  })
                }
                className={INPUT_CLS}
              >
                <option value="generic_http">generic_http (Standard Webhook)</option>
                <option value="openai_moderation">openai_moderation (Text &amp; Image)</option>
              </select>
            )}
          </Field>
        </div>

        {(form.provider === 'generic_http' || form.provider === 'openai_moderation') && (
          <Field
            label={
              form.provider === 'generic_http'
                ? 'Webhook Endpoint URL (HTTPS)'
                : 'Moderation Base URL (optional, defaults to OpenAI)'
            }
          >
            <input
              id="guardrail-def-url"
              name="url"
              aria-label="Endpoint URL"
              type="url"
              value={form.url}
              onChange={(e) => onChange({ ...form, url: e.target.value })}
              placeholder={
                form.provider === 'generic_http'
                  ? 'https://guardrails.internal.corp/v1/evaluate'
                  : 'https://api.openai.com/v1'
              }
              className={MONO_INPUT_CLS}
              required={form.provider === 'generic_http'}
            />
          </Field>
        )}

        {form.provider === 'openai_moderation' && (
          <Field label="Moderation Model">
            <input
              id="guardrail-def-model"
              name="model"
              aria-label="Moderation Model"
              type="text"
              value={form.model}
              onChange={(e) => onChange({ ...form, model: e.target.value })}
              placeholder="omni-moderation-latest"
              className={MONO_INPUT_CLS}
            />
          </Field>
        )}

        <Field
          label={
            editingDef?.has_secrets
              ? 'Vault Secret Token / API Key (leave blank to keep existing)'
              : 'Vault Secret Token / API Key (write-only, encrypted at rest)'
          }
        >
          <input
            id="guardrail-def-secret-token"
            name="secretToken"
            aria-label="Vault Secret Token or API Key"
            type="password"
            value={form.secretToken}
            onChange={(e) => onChange({ ...form, secretToken: e.target.value })}
            placeholder="Optional Bearer token or provider API key"
            className={MONO_INPUT_CLS}
            autoComplete="new-password"
          />
        </Field>

        <Field label="Lifecycle Hooks">
          <div className="flex flex-wrap gap-2">
            {HOOK_OPTIONS.map((h) => {
              const active = form.event_hooks.includes(h);
              return (
                <button
                  key={h}
                  type="button"
                  onClick={() => toggleHook(h)}
                  className={`px-2.5 py-1 rounded text-xs font-mono transition ${
                    active
                      ? 'bg-accent-soft text-accent-primary border border-accent-primary/40'
                      : 'bg-surface-elevated text-brand-muted border border-border-subtle'
                  }`}
                >
                  {h}
                </button>
              );
            })}
          </div>
        </Field>

        <div className="grid grid-cols-2 gap-3">
          <Field label="Timeout (ms)">
            <input
              id="guardrail-def-timeout-ms"
              name="timeoutMs"
              aria-label="Timeout in milliseconds"
              type="number"
              min={100}
              max={30000}
              value={form.timeout_ms}
              onChange={(e) => onChange({ ...form, timeout_ms: Number(e.target.value) })}
              className={MONO_INPUT_CLS}
            />
          </Field>
          <Field label="Precedence (lower runs first)">
            <input
              id="guardrail-def-precedence"
              name="precedence"
              aria-label="Precedence"
              type="number"
              value={form.precedence}
              onChange={(e) => onChange({ ...form, precedence: Number(e.target.value) })}
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>

        <div className="flex items-center gap-6 text-xs text-brand-body">
          <label htmlFor="guardrail-def-enabled" className="inline-flex items-center gap-2 cursor-pointer">
            <input
              id="guardrail-def-enabled"
              name="enabled"
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => onChange({ ...form, enabled: e.target.checked })}
              className="rounded border-border-strong"
            />
            <span>Enabled</span>
          </label>
          <label htmlFor="guardrail-def-fail-open" className="inline-flex items-center gap-2 cursor-pointer">
            <input
              id="guardrail-def-fail-open"
              name="failOpen"
              type="checkbox"
              checked={form.fail_open}
              onChange={(e) => onChange({ ...form, fail_open: e.target.checked })}
              className="rounded border-border-strong"
            />
            <span>Fail-open on webhook error/timeout (default: fail-closed)</span>
          </label>
        </div>

        <div className="flex justify-end gap-2 pt-3 border-t border-border-subtle">
          <button type="button" onClick={onClose} className={BTN_CANCEL}>
            Cancel
          </button>
          <button type="submit" disabled={isPending} className={BTN_PRIMARY}>
            {isPending ? 'Saving...' : editingDef ? 'Save Changes' : 'Create Guardrail'}
          </button>
        </div>
      </form>
    </Modal>
  );
};
