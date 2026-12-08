import React, { useState, useEffect } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { Badge } from '../components/common/Badge';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { ErrorAlert } from '../components/common/ErrorAlert';
import { BTN_PRIMARY } from '../components/common/Modal';
import {
  GuardrailPolicy,
  GuardrailDefinition,
  GuardrailDefinitionWriteRequest,
} from '../types';
import { ShieldCheck, Check } from 'lucide-react';
import { BuiltInPolicyCard } from './guardrails/BuiltInPolicyCard';
import { ExternalDefinitionsCard } from './guardrails/ExternalDefinitionsCard';
import { GuardrailMetricsCard } from './guardrails/GuardrailMetricsCard';
import { PolicySimulatorCard } from './guardrails/PolicySimulatorCard';
import {
  GuardrailDefinitionModal,
  WebhookFormState,
  emptyWebhookForm,
} from './guardrails/GuardrailDefinitionModal';

const normalizePolicy = (p: GuardrailPolicy): GuardrailPolicy => ({
  ...p,
  mode: p.mode || 'enforce',
  scan_all_roles: p.scan_all_roles ?? true,
  enable_prompt_injection: p.enable_prompt_injection ?? false,
  prompt_injection_action: p.prompt_injection_action || 'block',
  enable_pii_detection: p.enable_pii_detection ?? false,
  pii_action: p.pii_action || 'redact',
  enable_secret_detection: p.enable_secret_detection ?? false,
  secret_action: p.secret_action || 'block',
  redact_output_pii: p.redact_output_pii ?? false,
  blocked_keywords: p.blocked_keywords || [],
  blocked_patterns: p.blocked_patterns || [],
  enable_toxicity_filter: p.enable_toxicity_filter ?? false,
  toxicity_action: p.toxicity_action || 'block',
  toxicity_threshold: p.toxicity_threshold || 'medium',
  enabled_content_categories: p.enabled_content_categories || [],
  content_exceptions: p.content_exceptions || [],
});

export const GuardrailsView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { isPlatformAdmin, canWriteOrg } = usePermissions();
  const orgId = activeOrgId;
  const queryClient = useQueryClient();

  const telemetryQuery = useQuery({
    queryKey: ['admin', 'telemetry', sessionVersion],
    queryFn: () => adminApi.getTelemetryMetrics(adminKey),
    enabled: isUnlocked && isPlatformAdmin,
    staleTime: 15000,
  });

  const [policy, setPolicy] = useState<GuardrailPolicy>(() =>
    normalizePolicy({
      org_id: orgId,
      mode: 'enforce',
      scan_all_roles: true,
      enable_prompt_injection: false,
      prompt_injection_action: 'block',
      enable_pii_detection: false,
      pii_action: 'redact',
      enable_secret_detection: false,
      secret_action: 'block',
      redact_output_pii: false,
    })
  );
  const [savedNotice, setSavedNotice] = useState(false);

  const policyQuery = useQuery({
    queryKey: ['guardrail-policy', sessionVersion, orgId],
    queryFn: () => adminApi.getGuardrailPolicy(adminKey, orgId),
    enabled: isUnlocked && Boolean(orgId),
  });

  useEffect(() => {
    if (policyQuery.data) {
      setPolicy(normalizePolicy({ ...policyQuery.data, org_id: orgId }));
    }
  }, [policyQuery.data, orgId]);

  const savePolicyMut = useMutation({
    mutationFn: (next: GuardrailPolicy) => adminApi.setGuardrailPolicy(adminKey, orgId, next),
    onSuccess: (updated) => {
      setPolicy(normalizePolicy(updated));
      queryClient.setQueryData(['guardrail-policy', sessionVersion, orgId], updated);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 2500);
    },
  });

  const defsQuery = useQuery({
    queryKey: ['guardrail-definitions', sessionVersion, orgId],
    queryFn: () => adminApi.listGuardrailDefinitions(adminKey, orgId),
    enabled: isUnlocked && Boolean(orgId),
  });

  const [modalOpen, setModalOpen] = useState(false);
  const [editingDef, setEditingDef] = useState<GuardrailDefinition | null>(null);
  const [deletingDef, setDeletingDef] = useState<GuardrailDefinition | null>(null);
  const [form, setForm] = useState<WebhookFormState>(emptyWebhookForm);
  const [formErr, setFormErr] = useState('');

  const openCreateModal = () => {
    setEditingDef(null);
    setForm(emptyWebhookForm());
    setFormErr('');
    setModalOpen(true);
  };

  const openEditModal = (def: GuardrailDefinition) => {
    setEditingDef(def);
    setForm({
      id: def.id,
      name: def.name,
      provider: def.provider,
      event_hooks: def.event_hooks && def.event_hooks.length > 0 ? def.event_hooks : ['pre_call'],
      enabled: def.enabled,
      timeout_ms: def.timeout_ms ?? 2000,
      fail_open: def.fail_open,
      precedence: def.precedence ?? 10,
      url: String(def.config?.url || def.config?.base_url || ''),
      model: String(def.config?.model || 'omni-moderation-latest'),
      secretToken: '',
    });
    setFormErr('');
    setModalOpen(true);
  };

  const upsertDefMut = useMutation({
    mutationFn: async (state: WebhookFormState) => {
      const baseConfig: Record<string, unknown> =
        editingDef && editingDef.config && editingDef.provider === state.provider
          ? { ...editingDef.config }
          : {};
      if (state.provider === 'generic_http') {
        if (state.url.trim()) baseConfig.url = state.url.trim();
      } else if (state.provider === 'openai_moderation') {
        if (state.model.trim()) baseConfig.model = state.model.trim();
        if (state.url.trim()) baseConfig.base_url = state.url.trim();
        else delete baseConfig.base_url;
      }
      const payload: GuardrailDefinitionWriteRequest = {
        name: state.name.trim(),
        provider: state.provider,
        event_hooks: state.event_hooks.length > 0 ? state.event_hooks : ['pre_call'],
        enabled: state.enabled,
        timeout_ms: Number(state.timeout_ms) || 2000,
        fail_open: state.fail_open,
        precedence: Number.isFinite(Number(state.precedence)) ? Number(state.precedence) : 0,
        config: baseConfig,
      };
      if (state.secretToken.trim()) {
        payload.secrets =
          state.provider === 'openai_moderation'
            ? { api_key: state.secretToken.trim() }
            : { bearer_token: state.secretToken.trim() };
      }
      if (editingDef) {
        return adminApi.updateGuardrailDefinition(adminKey, editingDef.id, payload);
      }
      return adminApi.createGuardrailDefinition(adminKey, orgId, payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['guardrail-definitions', sessionVersion, orgId] });
      setModalOpen(false);
    },
    onError: (err: any) => {
      setFormErr(err?.message || 'Failed to save guardrail definition');
    },
  });

  const toggleDefMut = useMutation({
    mutationFn: (def: GuardrailDefinition) =>
      adminApi.updateGuardrailDefinition(adminKey, def.id, {
        name: def.name,
        provider: def.provider,
        event_hooks: def.event_hooks,
        enabled: !def.enabled,
        timeout_ms: def.timeout_ms,
        fail_open: def.fail_open,
        precedence: def.precedence,
        config: def.config,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['guardrail-definitions', sessionVersion, orgId] });
    },
  });

  const deleteDefMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteGuardrailDefinition(adminKey, id),
    onSuccess: () => {
      setDeletingDef(null);
      queryClient.invalidateQueries({ queryKey: ['guardrail-definitions', sessionVersion, orgId] });
    },
  });

  const defs = defsQuery.data?.data || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-brand-title flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-accent-primary" />
            Guardrails &amp; Security Policy
          </h1>
          <p className="text-xs text-brand-muted mt-0.5">
            Configure built-in prompt injection, PII masking, secret leak prevention, content moderation, and SSRF-enforced external webhooks for{' '}
            <span className="font-mono text-brand-body">{orgId}</span>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {savedNotice && (
            <Badge variant="success">
              <span className="inline-flex items-center gap-1">
                <Check className="w-3 h-3" /> Saved
              </span>
            </Badge>
          )}
          {canWriteOrg && (
            <button
              type="button"
              onClick={() => savePolicyMut.mutate(policy)}
              disabled={savePolicyMut.isPending || !orgId}
              className={BTN_PRIMARY}
            >
              {savePolicyMut.isPending ? 'Saving...' : 'Save Organization Policy'}
            </button>
          )}
        </div>
      </div>

      {policyQuery.error && <ErrorAlert error={policyQuery.error} />}
      {savePolicyMut.error && <ErrorAlert error={savePolicyMut.error} />}
      {toggleDefMut.error && <ErrorAlert error={toggleDefMut.error} title="Failed to toggle guardrail" />}
      {deleteDefMut.error && <ErrorAlert error={deleteDefMut.error} title="Failed to delete guardrail" />}

      <GuardrailMetricsCard
        policy={policy}
        defs={defs}
        metrics={telemetryQuery.data?.guardrail_metrics || []}
      />

      <BuiltInPolicyCard policy={policy} canWriteOrg={canWriteOrg} onChange={setPolicy} />

      <ExternalDefinitionsCard
        defs={defs}
        error={defsQuery.error}
        canWriteOrg={canWriteOrg}
        onCreate={openCreateModal}
        onEdit={openEditModal}
        onToggle={(def) => toggleDefMut.mutate(def)}
        onDelete={(id) => {
          const target = defs.find((d) => d.id === id) || null;
          setDeletingDef(target);
        }}
      />

      <ConfirmDialog
        open={!!deletingDef}
        title="Delete External Guardrail"
        description={`Delete guardrail "${deletingDef?.name || ''}"? Live traffic will immediately stop invoking this webhook.`}
        confirmLabel="Delete Guardrail"
        busyLabel="Deleting..."
        pending={deleteDefMut.isPending}
        onCancel={() => setDeletingDef(null)}
        onConfirm={() => {
          if (deletingDef) deleteDefMut.mutate(deletingDef.id);
        }}
      />

      <PolicySimulatorCard adminKey={adminKey} orgId={orgId} policy={policy} />

      <GuardrailDefinitionModal
        isOpen={modalOpen}
        editingDef={editingDef}
        form={form}
        formErr={formErr}
        isPending={upsertDefMut.isPending}
        onClose={() => setModalOpen(false)}
        onChange={setForm}
        onError={setFormErr}
        onSubmit={(state) => upsertDefMut.mutate(state)}
      />
    </div>
  );
};
