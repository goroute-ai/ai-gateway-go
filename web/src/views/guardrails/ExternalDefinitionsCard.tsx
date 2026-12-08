import React from 'react';
import { Badge } from '../../components/common/Badge';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { BTN_ACC, CARD_CLS, EMPTY_CLS, THEAD_CLS } from '../../components/common/Modal';
import { GuardrailDefinition } from '../../types';
import { Pencil, Plus, Trash2, Webhook } from 'lucide-react';

interface ExternalDefinitionsCardProps {
  defs: GuardrailDefinition[];
  error: unknown;
  canWriteOrg: boolean;
  onCreate: () => void;
  onEdit: (def: GuardrailDefinition) => void;
  onToggle: (def: GuardrailDefinition) => void;
  onDelete: (id: string) => void;
}

export const ExternalDefinitionsCard: React.FC<ExternalDefinitionsCardProps> = ({
  defs,
  error,
  canWriteOrg,
  onCreate,
  onEdit,
  onToggle,
  onDelete,
}) => (
  <div className={`${CARD_CLS} overflow-hidden`}>
    <div className="px-5 py-4 border-b border-border-subtle flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2">
          <Webhook className="w-4 h-4 text-accent-primary" />
          External Guardrail Webhooks &amp; Moderation
        </h2>
        <p className="text-xs text-brand-muted mt-0.5">
          Connect custom HTTP guardrail microservices (<code className="font-mono">generic_http</code>) or OpenAI Moderation (<code className="font-mono">openai_moderation</code>) over SSRF-enforced egress with Vault-encrypted secrets.
        </p>
      </div>
      {canWriteOrg && (
        <button type="button" onClick={onCreate} className={BTN_ACC}>
          <Plus className="w-3.5 h-3.5" /> New Guardrail
        </button>
      )}
    </div>

    {Boolean(error) && (
      <div className="p-4">
        <ErrorAlert error={error} />
      </div>
    )}

    <div className="overflow-x-auto">
      <table className="w-full text-left border-collapse text-xs">
        <thead>
          <tr className={THEAD_CLS}>
            <th scope="col" className="py-2.5 px-4">Name</th>
            <th scope="col" className="py-2.5 px-4">Provider</th>
            <th scope="col" className="py-2.5 px-4">Hooks</th>
            <th scope="col" className="py-2.5 px-4">Fail Mode</th>
            <th scope="col" className="py-2.5 px-4">Secrets</th>
            <th scope="col" className="py-2.5 px-4">Status</th>
            {canWriteOrg && <th scope="col" className="py-2.5 px-4 text-right">Actions</th>}
          </tr>
        </thead>
        <tbody className="divide-y divide-border-subtle">
          {defs.length === 0 ? (
            <tr>
              <td colSpan={canWriteOrg ? 7 : 6} className={EMPTY_CLS}>
                No external guardrails configured. Built-in organization policy runs locally with zero external calls.
              </td>
            </tr>
          ) : (
            defs.map((def) => (
              <tr key={def.id} className="hover:bg-surface-elevated/40">
                <td className="py-2.5 px-4 font-medium text-brand-title">
                  <div>{def.name}</div>
                  <div className="text-xs font-mono text-brand-muted truncate max-w-xs">
                    {String(def.config?.url || def.config?.base_url || def.config?.model || def.id)}
                  </div>
                </td>
                <td className="py-2.5 px-4 font-mono text-brand-body">{def.provider}</td>
                <td className="py-2.5 px-4">
                  <div className="flex flex-wrap gap-1">
                    {(def.event_hooks || ['pre_call']).map((h) => (
                      <Badge key={h} variant="neutral">
                        {h}
                      </Badge>
                    ))}
                  </div>
                </td>
                <td className="py-2.5 px-4 font-mono text-xs">
                  {def.fail_open ? (
                    <Badge variant="warning">fail-open</Badge>
                  ) : (
                    <Badge variant="info">fail-closed</Badge>
                  )}
                </td>
                <td className="py-2.5 px-4">
                  {def.has_secrets ? (
                    <Badge variant="success">Vault Encrypted</Badge>
                  ) : (
                    <span className="text-brand-muted font-mono text-xs">none</span>
                  )}
                </td>
                <td className="py-2.5 px-4">
                  {canWriteOrg ? (
                    <button
                      type="button"
                      onClick={() => onToggle(def)}
                      className="rounded"
                      aria-pressed={def.enabled}
                      aria-label={`${def.name}: ${def.enabled ? 'enabled' : 'disabled'}`}
                      title={def.enabled ? 'Click to disable' : 'Click to enable'}
                    >
                      <Badge variant={def.enabled ? 'success' : 'neutral'}>
                        {def.enabled ? 'enabled' : 'disabled'}
                      </Badge>
                    </button>
                  ) : (
                    <Badge variant={def.enabled ? 'success' : 'neutral'}>
                      {def.enabled ? 'enabled' : 'disabled'}
                    </Badge>
                  )}
                </td>
                {canWriteOrg && (
                  <td className="py-2.5 px-4 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onEdit(def)}
                        className="p-1.5 rounded hover:bg-surface-elevated text-brand-muted hover:text-brand-title"
                        aria-label={`Edit guardrail ${def.name}`}
                        title="Edit Guardrail"
                      >
                        <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDelete(def.id)}
                        className="p-1.5 rounded hover:bg-status-danger/10 text-brand-muted hover:text-status-danger"
                        aria-label={`Delete guardrail ${def.name}`}
                        title="Delete Guardrail"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                )}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  </div>
);
