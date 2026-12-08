import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../../api/admin';
import { useAuth } from '../../context/AuthContext';
import { usePermissions } from '../../hooks/usePermissions';
import { FormModal, INPUT_CLS, MONO_INPUT_CLS, BTN_PRIMARY } from '../../components/common/Modal';
import { ConfirmDialog } from '../../components/common/ConfirmDialog';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { CopyChip } from '../../ui/CopyChip';
import { Plus, Trash2 } from 'lucide-react';

const cell = 'px-4 py-2.5';

export const JWTMappingsTab: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { canWriteOrg } = usePermissions();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [f, setF] = useState({ issuer: '', claim_name: 'groups', claim_value: '', virtual_key_id: '' });

  const q = useQuery({
    queryKey: ['admin', 'jwt-mappings', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listJWTMappings(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });
  const keysQ = useQuery({
    queryKey: ['admin', 'keys', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listKeys(adminKey, { org_id: activeOrgId }),
    enabled: isUnlocked && !!activeOrgId,
  });

  const inv = () => qc.invalidateQueries({ queryKey: ['admin', 'jwt-mappings', sessionVersion] });
  const createMut = useMutation({
    mutationFn: () => adminApi.createJWTMapping(adminKey, { org_id: activeOrgId, ...f }),
    onSuccess: () => { inv(); setOpen(false); },
  });
  const delMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteJWTMapping(adminKey, id),
    onSuccess: () => {
      setDeletingId(null);
      inv();
    },
  });

  const mappings = q.data?.data || [];
  const keys = keysQ.data?.data || [];

  return (
    <div className="space-y-3">
      <div className="flex justify-between items-center">
        <p className="text-xs text-brand-muted">Map verified OIDC/JWT <code className="font-mono">(issuer, claim_name, claim_value)</code> tuples directly to scoped Virtual Keys.</p>
        {canWriteOrg && (
          <button onClick={() => { setF({ issuer: '', claim_name: 'groups', claim_value: '', virtual_key_id: keys[0]?.id || '' }); setOpen(true); }} className={`${BTN_PRIMARY} flex items-center gap-1`}>
            <Plus className="w-3.5 h-3.5" />New JWT Mapping
          </button>
        )}
      </div>
      {(q.error || delMut.error) && <ErrorAlert error={q.error || delMut.error} title="JWT Mappings error" />}
      <div className="bg-surface-base border border-border-subtle rounded-xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-surface-elevated border-b border-border-subtle text-brand-muted font-mono uppercase text-xs">
            <tr>{(canWriteOrg ? ['Issuer', 'Claim', 'Value', 'Virtual Key ID', 'Actions'] : ['Issuer', 'Claim', 'Value', 'Virtual Key ID']).map((h) => <th key={h} scope="col" className={cell}>{h}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {mappings.length === 0 ? (
              <tr><td colSpan={canWriteOrg ? 5 : 4} className="px-4 py-8 text-center text-brand-muted">No JWT key mappings configured for {activeOrgId}.</td></tr>
            ) : mappings.map((m) => (
              <tr key={m.id}>
                <td className={`${cell} font-mono text-brand-title`}>{m.issuer}</td>
                <td className={`${cell} font-mono text-accent-primary`}>{m.claim_name}</td>
                <td className={`${cell} font-mono`}>{m.claim_value}</td>
                <td className={`${cell} font-mono text-brand-muted`}><CopyChip value={m.virtual_key_id} label="Virtual Key ID" /></td>
                {canWriteOrg && (
                  <td className={cell}>
                    <button type="button" onClick={() => setDeletingId(m.id)} disabled={delMut.isPending} aria-label="Delete JWT mapping" className="p-1 text-brand-muted" title="Delete"><Trash2 className="w-3.5 h-3.5" /></button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <FormModal open={open} onClose={() => setOpen(false)} title="Create JWT Key Mapping" pending={createMut.isPending} submitLabel="Create" onSubmit={() => createMut.mutate()}>
        {!!createMut.error && <ErrorAlert error={createMut.error} title="Create mapping failed" />}
        <input id="jwt-mapping-issuer" name="issuer" aria-label="OIDC Issuer URL" required value={f.issuer} onChange={(e) => setF({ ...f, issuer: e.target.value })} placeholder="OIDC Issuer URL (e.g. https://idp.example.com/realms/prod) *" className={MONO_INPUT_CLS} />
        <div className="grid grid-cols-2 gap-2">
          <input id="jwt-mapping-claim-name" name="claimName" aria-label="Claim Name" required value={f.claim_name} onChange={(e) => setF({ ...f, claim_name: e.target.value })} placeholder="Claim Name (e.g. groups, sub) *" className={MONO_INPUT_CLS} />
          <input id="jwt-mapping-claim-value" name="claimValue" aria-label="Claim Value" required value={f.claim_value} onChange={(e) => setF({ ...f, claim_value: e.target.value })} placeholder="Claim Value *" className={MONO_INPUT_CLS} />
        </div>
        <select id="jwt-mapping-virtual-key" name="virtualKeyId" aria-label="Target Virtual Key" required value={f.virtual_key_id} onChange={(e) => setF({ ...f, virtual_key_id: e.target.value })} className={INPUT_CLS}>
          <option value="">Target Virtual Key *</option>
          {keys.map((k) => <option key={k.id} value={k.id}>{k.name} ({k.key_prefix})</option>)}
        </select>
      </FormModal>
      <ConfirmDialog
        open={!!deletingId}
        title="Delete JWT Key Mapping"
        description="Delete this JWT claim-to-key mapping? Tokens relying on it will stop resolving to the bound virtual key."
        confirmLabel="Delete Mapping"
        busyLabel="Deleting..."
        pending={delMut.isPending}
        onCancel={() => setDeletingId(null)}
        onConfirm={() => {
          if (deletingId) delMut.mutate(deletingId);
        }}
      />
    </div>
  );
};

export default JWTMappingsTab;
