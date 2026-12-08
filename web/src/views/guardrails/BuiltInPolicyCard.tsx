import React, { useState } from 'react';
import { CARD_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import { GuardrailPolicy, GuardrailPolicyAction } from '../../types';
import { AlertTriangle, Lock, Key, Layers, Plus, X } from 'lucide-react';

const CONTENT_CATEGORIES = [
  'bias',
  'denied_insults',
  'harm_toxic_abuse',
  'harmful_self_harm',
  'harmful_violence',
] as const;

const GuardrailRuleCard: React.FC<{
  fieldId: string;
  icon: React.ReactNode;
  title: string;
  desc: string;
  enabled: boolean;
  onToggle: (v: boolean) => void;
  action: GuardrailPolicyAction;
  onAction: (a: GuardrailPolicyAction) => void;
  actions: readonly GuardrailPolicyAction[];
  activeCls: string;
  extra?: React.ReactNode;
}> = ({ fieldId, icon, title, desc, enabled, onToggle, action, onAction, actions, activeCls, extra }) => (
  <div className="p-3.5 bg-surface-elevated/40 border border-border-subtle rounded-lg space-y-3">
    <div className="flex items-center justify-between gap-4">
      <div>
        <div className="text-xs font-semibold text-brand-title flex items-center gap-2">
          {icon}
          {title}
        </div>
        <p className="text-[11px] text-brand-muted mt-0.5">{desc}</p>
      </div>
      <label htmlFor={fieldId} className="relative inline-flex items-center cursor-pointer shrink-0">
        <input
          id={fieldId}
          name={fieldId}
          aria-label={`Enable ${title}`}
          type="checkbox"
          checked={enabled}
          onChange={(e) => onToggle(e.target.checked)}
          className="sr-only peer"
        />
        <div className="w-9 h-5 bg-border-strong rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-primary" />
      </label>
    </div>
    {enabled && (
      <div className="space-y-2 pt-2 border-t border-border-subtle text-xs font-mono">
        <div className="flex items-center gap-3">
          <span className="text-brand-muted text-[11px]">Action:</span>
          <div className="flex gap-2">
            {actions.map((act) => (
              <button
                key={act}
                type="button"
                onClick={() => onAction(act)}
                className={`px-2 py-0.5 rounded text-[11px] uppercase transition ${
                  action === act
                    ? activeCls
                    : 'bg-surface-elevated text-brand-muted border border-border-subtle hover:text-brand-title'
                }`}
              >
                {act}
              </button>
            ))}
          </div>
        </div>
        {extra}
      </div>
    )}
  </div>
);

const TagListField: React.FC<{
  fieldId: string;
  ariaLabel: string;
  items: string[];
  onChange: (next: string[]) => void;
  placeholder: string;
  emptyText: string;
}> = ({ fieldId, ariaLabel, items, onChange, placeholder, emptyText }) => {
  const [draft, setDraft] = useState('');
  const add = () => {
    const val = draft.trim();
    if (val && !items.includes(val)) {
      onChange([...items, val]);
      setDraft('');
    }
  };
  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        <input
          id={fieldId}
          name={fieldId}
          aria-label={ariaLabel}
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              add();
            }
          }}
          placeholder={placeholder}
          className={MONO_INPUT_CLS}
        />
        <button
          type="button"
          onClick={add}
          className="px-3 py-1.5 rounded-lg bg-surface-elevated border border-border-strong text-xs text-brand-body hover:text-brand-title flex items-center gap-1 shrink-0"
        >
          <Plus className="w-3.5 h-3.5" /> Add
        </button>
      </div>
      {items.length === 0 ? (
        <p className="text-[11px] text-brand-muted font-mono">{emptyText}</p>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {items.map((item) => (
            <span
              key={item}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-elevated border border-border-subtle text-[11px] font-mono text-brand-body"
            >
              {item}
              <button
                type="button"
                onClick={() => onChange(items.filter((x) => x !== item))}
                className="text-brand-muted hover:text-status-danger"
                aria-label={`Remove ${item}`}
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
};

interface BuiltInPolicyCardProps {
  policy: GuardrailPolicy;
  canWriteOrg: boolean;
  onChange: (next: GuardrailPolicy) => void;
}

export const BuiltInPolicyCard: React.FC<BuiltInPolicyCardProps> = ({
  policy,
  canWriteOrg,
  onChange,
}) => {
  const toggleCategory = (cat: string) => {
    const cur = policy.enabled_content_categories || [];
    const next = cur.includes(cat) ? cur.filter((c) => c !== cat) : [...cur, cat];
    onChange({ ...policy, enabled_content_categories: next });
  };

  return (
    <fieldset disabled={!canWriteOrg} className={`${CARD_CLS} p-5 space-y-4 disabled:opacity-90`}>
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div>
          <h2 className="text-sm font-semibold text-brand-title">Built-In Organization Policy</h2>
          <p className="text-xs text-brand-muted">
            Zero-latency local evaluation on every request, response, and SSE stream.
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono">
          <div className="flex items-center gap-1.5">
            <span className="text-brand-muted">Mode:</span>
            {(['enforce', 'logging_only'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onChange({ ...policy, mode: m })}
                className={`px-2.5 py-1 rounded text-[11px] uppercase transition ${
                  (policy.mode || 'enforce') === m
                    ? 'bg-accent-soft text-accent-primary border border-accent-primary/40'
                    : 'bg-surface-elevated text-brand-muted border border-border-subtle hover:text-brand-title'
                }`}
              >
                {m}
              </button>
            ))}
          </div>
          <label
            htmlFor="guardrail-scan-all-roles"
            className="inline-flex items-center gap-2 cursor-pointer text-brand-body"
          >
            <input
              id="guardrail-scan-all-roles"
              name="scanAllRoles"
              type="checkbox"
              checked={policy.scan_all_roles ?? true}
              onChange={(e) => onChange({ ...policy, scan_all_roles: e.target.checked })}
              className="rounded border-border-strong"
            />
            <span>Scan all roles</span>
          </label>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
        <GuardrailRuleCard
          fieldId="guardrail-enable-prompt-injection"
          icon={<AlertTriangle className="w-3.5 h-3.5 text-status-warning" />}
          title="Prompt Injection Protection"
          desc="Unicode NFKC & zero-width normalized signature scanning across user and tool messages."
          enabled={policy.enable_prompt_injection}
          onToggle={(v) => onChange({ ...policy, enable_prompt_injection: v })}
          action={policy.prompt_injection_action}
          onAction={(a) => onChange({ ...policy, prompt_injection_action: a })}
          actions={['block', 'audit']}
          activeCls="bg-status-warning/15 text-status-warning border border-status-warning/40"
        />

        <GuardrailRuleCard
          fieldId="guardrail-enable-pii-detection"
          icon={<Lock className="w-3.5 h-3.5 text-accent-primary" />}
          title="PII Detection & Masking"
          desc="Detects emails, US SSNs, Luhn-validated payment cards, phone numbers, and IPv4 addresses."
          enabled={policy.enable_pii_detection}
          onToggle={(v) => onChange({ ...policy, enable_pii_detection: v })}
          action={policy.pii_action}
          onAction={(a) => onChange({ ...policy, pii_action: a })}
          actions={['redact', 'block', 'audit']}
          activeCls="bg-accent-soft text-accent-primary border border-accent-primary/40"
          extra={
            <label
              htmlFor="guardrail-redact-output-pii"
              className="inline-flex items-center gap-2 cursor-pointer text-[11px] text-brand-body pt-1"
            >
              <input
                id="guardrail-redact-output-pii"
                name="redactOutputPii"
                type="checkbox"
                checked={policy.redact_output_pii}
                onChange={(e) => onChange({ ...policy, redact_output_pii: e.target.checked })}
                className="rounded border-border-strong"
              />
              <span>Redact PII &amp; secrets in model responses and SSE streams</span>
            </label>
          }
        />

        <GuardrailRuleCard
          fieldId="guardrail-enable-secret-detection"
          icon={<Key className="w-3.5 h-3.5 text-status-danger" />}
          title="Secret & Provider Key Leak Protection"
          desc="Prevents API keys (OpenAI, AWS, GitHub, Slack, Google) and PEM private keys from leaking."
          enabled={policy.enable_secret_detection}
          onToggle={(v) => onChange({ ...policy, enable_secret_detection: v })}
          action={policy.secret_action}
          onAction={(a) => onChange({ ...policy, secret_action: a })}
          actions={['block', 'redact', 'audit']}
          activeCls="bg-status-danger/15 text-status-danger border border-status-danger/40"
        />

        <GuardrailRuleCard
          fieldId="guardrail-enable-toxicity-filter"
          icon={<Layers className="w-3.5 h-3.5 text-status-info" />}
          title="Built-In Content Moderation Packs"
          desc="Embedded safety categories (self-harm, violence, abuse, insults, bias) with threshold tuning."
          enabled={!!policy.enable_toxicity_filter}
          onToggle={(v) => onChange({ ...policy, enable_toxicity_filter: v })}
          action={policy.toxicity_action || 'block'}
          onAction={(a) => onChange({ ...policy, toxicity_action: a })}
          actions={['block', 'redact', 'audit']}
          activeCls="bg-status-info/15 text-status-info border border-status-info/40"
          extra={
            <div className="space-y-2 pt-1">
              <div className="flex items-center gap-2">
                <span className="text-brand-muted text-[11px]">Threshold:</span>
                {(['low', 'medium', 'high'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => onChange({ ...policy, toxicity_threshold: t })}
                    className={`px-2 py-0.5 rounded text-[10px] uppercase ${
                      (policy.toxicity_threshold || 'medium') === t
                        ? 'bg-status-info/20 text-status-info border border-status-info/40'
                        : 'bg-surface-elevated text-brand-muted border border-border-subtle'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {CONTENT_CATEGORIES.map((cat) => {
                  const active = (policy.enabled_content_categories || []).includes(cat);
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => toggleCategory(cat)}
                      className={`px-2 py-0.5 rounded text-[10px] ${
                        active
                          ? 'bg-accent-soft text-accent-primary border border-accent-primary/40'
                          : 'bg-surface-elevated text-brand-muted border border-border-subtle'
                      }`}
                    >
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>
          }
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-border-subtle">
        <div>
          <label
            htmlFor="guardrail-blocked-keyword-input"
            className="block text-xs font-semibold text-brand-title mb-1.5"
          >
            Blocked Keywords
          </label>
          <TagListField
            fieldId="guardrail-blocked-keyword-input"
            ariaLabel="Add restricted keyword or phrase"
            items={policy.blocked_keywords || []}
            onChange={(next) => onChange({ ...policy, blocked_keywords: next })}
            placeholder="Add restricted keyword or phrase..."
            emptyText="No blocked keywords configured."
          />
        </div>
        <div>
          <label
            htmlFor="guardrail-blocked-regex-input"
            className="block text-xs font-semibold text-brand-title mb-1.5"
          >
            Blocked Regex Patterns
          </label>
          <TagListField
            fieldId="guardrail-blocked-regex-input"
            ariaLabel="Add Go RE2 regex pattern"
            items={policy.blocked_patterns || []}
            onChange={(next) => onChange({ ...policy, blocked_patterns: next })}
            placeholder="Add Go RE2 regex (e.g. (?i)project-omega)..."
            emptyText="No custom regex patterns configured."
          />
        </div>
      </div>
    </fieldset>
  );
};
