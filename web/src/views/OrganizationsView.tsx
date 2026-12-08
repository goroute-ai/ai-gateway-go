import React, { Suspense, lazy, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { queryKeys } from '../api/queryKeys';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { useUrlParam } from '../hooks/useUrlState';
import { FormModal as BaseFormModal, Field, INPUT_CLS, MONO_INPUT_CLS, BTN_PRIMARY } from '../components/common/Modal';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { TabList, tabPanelProps } from '../components/common/TabList';
import { Badge } from '../components/common/Badge';
import { ErrorAlert } from '../components/common/ErrorAlert';
import { CopyChip } from '../ui/CopyChip';
import { ProgressMeter } from '../ui/ProgressMeter';
import {
  Allowlist3StateField,
  INHERIT_ALLOW,
  encodeAllowState,
  initAllowState,
} from '../components/common/Allowlist3State';
import {
  formatBudgetFallbacks,
  formatUSD,
  microsToUsdInput,
  parseBudgetFallbacks,
} from '../utils/budget';
import { parseOptionalUsdToMicros } from '../utils/money';
import type {
  Organization,
  Team,
  User,
  SelfServeBudgetPolicy,
} from '../types';
import { Building2, Users, Layers, ShieldCheck, Plus, Pencil, Trash2, FolderKanban, KeyRound, Shield } from 'lucide-react';

const ProjectsTab = lazy(() => import('./org/ProjectsTab'));
const AccessGroupsTab = lazy(() => import('./org/AccessGroupsTab'));
const JWTMappingsTab = lazy(() => import('./org/JWTMappingsTab'));

const cell = 'px-4 py-2.5';
const panel = 'bg-surface-base border border-border-subtle rounded-xl';
const rowCard = 'flex items-center justify-between p-2 rounded-lg bg-surface-elevated border border-border-subtle text-xs';
const icoBtn = 'p-1 text-brand-muted rounded';
const g2 = 'grid grid-cols-2 gap-3';

const FormModal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  maxWidth?: 'sm' | 'md' | 'lg' | 'xl' | '2xl';
  onSubmit: () => void;
  pending: boolean;
  disabled?: boolean;
  error: unknown;
  submitLabel?: string;
  children: React.ReactNode;
}> = ({ open, onClose, title, maxWidth, onSubmit, pending, disabled, error, submitLabel = 'Save', children }) => (
  <BaseFormModal open={open} onClose={onClose} title={title} maxWidth={maxWidth} onSubmit={onSubmit} pending={pending} disabled={disabled} submitLabel={submitLabel}>
    {!!error && <ErrorAlert error={error} title={`${title} failed`} />}
    {children}
  </BaseFormModal>
);

const SoftPolicyFields: React.FC<{
  idPrefix: string;
  f: Record<string, any>;
  set: (k: string, v: any) => void;
}> = ({ idPrefix, f, set }) => (
  <>
    <div className="grid grid-cols-2 gap-3 items-end">
      <Field label="Soft Alert USD">
        <input
          id={`${idPrefix}-soft-budget`}
          name={`${idPrefix}SoftBudget`}
          type="number"
          step="0.01"
          min="0"
          aria-label="Soft alert USD"
          value={f.softBudget || ''}
          onChange={(e) => set('softBudget', e.target.value)}
          placeholder="Soft Alert USD"
          className={INPUT_CLS}
        />
      </Field>
      <label htmlFor={`${idPrefix}-throttle`} className="flex items-center gap-2 pb-2 text-xs text-brand-body cursor-pointer">
        <input id={`${idPrefix}-throttle`} name={`${idPrefix}Throttle`} type="checkbox" checked={!!f.throttle} onChange={(e) => set('throttle', e.target.checked)} />
        <span>Throttle</span>
      </label>
    </div>
    <Field label="Budget Fallbacks">
      <textarea
        id={`${idPrefix}-fallbacks`}
        name={`${idPrefix}Fallbacks`}
        rows={2}
        aria-label="Budget fallbacks"
        value={f.fallbacks || ''}
        onChange={(e) => set('fallbacks', e.target.value)}
        placeholder="Fallbacks (model: fb1, fb2)"
        className={MONO_INPUT_CLS}
      />
    </Field>
  </>
);

const BASE_ROLES = ['developer', 'team_admin', 'org_admin', 'org_viewer', 'viewer', 'service_account'];

const ORG_TABS = ['orgs', 'teams', 'projects', 'users', 'access', 'jwt', 'policies'] as const;
type OrgTab = (typeof ORG_TABS)[number];

export const OrganizationsView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId, setActiveOrgId } = useAuth();
  const { isPlatformAdmin, canListOrgs, canManageOrgs, canWriteOrg, canWriteTeam, isReadOnly } = usePermissions();
  const roleOptions = isPlatformAdmin ? [...BASE_ROLES, 'platform_admin'] : BASE_ROLES;
  const memberRoleOptions = canWriteOrg ? roleOptions : ['developer', 'service_account', 'team_admin'];
  const qc = useQueryClient();
  const [tab, setTab] = useUrlParam<OrgTab>('tab', canListOrgs ? 'orgs' : 'teams', ORG_TABS);
  const [modal, setModal] = useState<'org' | 'team' | 'user' | 'sub' | 'policy' | 'members' | null>(null);
  const [confirmState, setConfirmState] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    variant: 'danger' | 'warning';
    run: () => void;
  } | null>(null);
  const [f, setF] = useState<Record<string, any>>({
    reset: 'monthly',
    role: 'developer',
    subProv: 'openai',
    subOn: true,
    subAuto: true,
    polOn: true,
    active: true,
    selfServe: 'disabled',
  });
  const [formErr, setFormErr] = useState<string | null>(null);
  const set = (k: string, v: any) => setF((p) => ({ ...p, [k]: v }));
  const openM = (kind: typeof modal, patch: Record<string, any>) => { setFormErr(null); saveMut.reset(); setF((p) => ({ ...p, ...patch })); setModal(kind); };
  const txt = (k: string, ph: string, type = 'text') => (
    <Field label={ph}>
      <input id={`org-view-${k}`} name={k} aria-label={ph.replace(/\s*\*$/, '')} type={type} min={type === 'number' ? '0' : undefined} step={ph.includes('USD') ? '0.01' : undefined} value={f[k] || ''} onChange={(e) => set(k, e.target.value)} placeholder={ph} className={INPUT_CLS} />
    </Field>
  );
  const chk = (k: string, label: string) => (
    <label htmlFor={`org-view-${k}`} className="flex items-center gap-2 text-xs text-brand-body"><input id={`org-view-${k}`} name={k} type="checkbox" checked={!!f[k]} onChange={(e) => set(k, e.target.checked)} />{label}</label>
  );

  const orgsQ = useQuery({ queryKey: queryKeys.orgs(sessionVersion), queryFn: () => adminApi.listOrgs(adminKey), enabled: isUnlocked && canListOrgs, staleTime: 60000 });
  const teamsQ = useQuery({ queryKey: queryKeys.teams(sessionVersion, activeOrgId), queryFn: () => adminApi.listTeams(adminKey, activeOrgId), enabled: isUnlocked && !!activeOrgId });
  const usersQ = useQuery({ queryKey: queryKeys.users(sessionVersion, activeOrgId), queryFn: () => adminApi.listUsers(adminKey, activeOrgId), enabled: isUnlocked && !!activeOrgId });
  const subsQ = useQuery({ queryKey: ['admin', 'org-subscriptions', sessionVersion, activeOrgId], queryFn: () => adminApi.getOrgSubscriptions(adminKey, activeOrgId), enabled: isUnlocked && !!activeOrgId && tab === 'policies' });
  const polsQ = useQuery({ queryKey: ['admin', 'org-model-policies', sessionVersion, activeOrgId], queryFn: () => adminApi.getOrgModelPolicies(adminKey, activeOrgId), enabled: isUnlocked && !!activeOrgId && tab === 'policies' });
  const membersQ = useQuery({ queryKey: ['admin', 'team-members', sessionVersion, f.membersTeamId], queryFn: () => adminApi.listTeamMembers(adminKey, f.membersTeamId, activeOrgId), enabled: isUnlocked && modal === 'members' && !!f.membersTeamId });

  const inv = (k: string) => qc.invalidateQueries({ queryKey: ['admin', k, sessionVersion] });
  const saveMut = useMutation({
    mutationFn: ({ fn }: { k: string; fn: () => Promise<any>; pick?: boolean }) => fn(),
    onSuccess: (res, vars) => { inv(vars.k); setModal(null); if (vars.pick && res?.id && !f.editOrgId) setActiveOrgId(res.id); },
  });
  const delMut = useMutation({
    mutationFn: ({ kind, id }: { kind: 'teams' | 'users'; id: string }) =>
      kind === 'teams' ? adminApi.deleteTeam(adminKey, id) : adminApi.deleteUser(adminKey, id),
    onSuccess: (_, v) => inv(v.kind),
  });

  const budgetPatch = (budgetKey: string, zeroDefault = false) => {
    setFormErr(null);
    const maxB = parseOptionalUsdToMicros(f[budgetKey] || '');
    const softB = parseOptionalUsdToMicros(f.softBudget || '');
    const fb = parseBudgetFallbacks(f.fallbacks || '');
    return {
      ...(maxB !== undefined ? { max_budget_micros: maxB } : zeroDefault ? { max_budget_micros: 0 } : {}),
      ...(softB !== undefined ? { soft_budget_micros: softB } : zeroDefault ? { soft_budget_micros: 0 } : {}),
      throttle_on_budget_exceeded: !!f.throttle,
      ...(Object.keys(fb).length > 0 || zeroDefault ? { budget_fallbacks: fb } : {}),
    };
  };
  const softInit = (e?: any) => ({
    softBudget: e ? microsToUsdInput(e.soft_budget_micros) : '',
    throttle: !!e?.throttle_on_budget_exceeded,
    fallbacks: e ? formatBudgetFallbacks(e.budget_fallbacks) : '',
  });
  const splitCSV = (v?: string) => (v || '').split(',').map((s) => s.trim()).filter(Boolean);

  const orgs = orgsQ.data?.data || [];
  const teams = teamsQ.data?.data || [];
  const users = usersQ.data?.data || [];
  const subs = subsQ.data?.data || [];
  const pols = polsQ.data?.data || [];
  const topErr = orgsQ.error || teamsQ.error || delMut.error || usersQ.error || subsQ.error || polsQ.error || (!modal && saveMut.error);

  const renderBudgetCell = (entity: { name?: string; email?: string; max_budget_micros?: number; soft_budget_micros?: number; spent_micros?: number; throttle_on_budget_exceeded?: boolean; budget_fallbacks?: Record<string, string[]> }) => {
    const softHit = !!entity.soft_budget_micros && entity.soft_budget_micros > 0 && (entity.spent_micros ?? 0) >= entity.soft_budget_micros;
    const fbCount = entity.budget_fallbacks ? Object.keys(entity.budget_fallbacks).length : 0;
    return (
      <div className="font-mono tabular-nums space-y-1">
        <div className="text-brand-body">{entity.max_budget_micros ? formatUSD(entity.max_budget_micros) : 'Unlimited'}</div>
        {entity.max_budget_micros ? (
          <ProgressMeter
            spentMicros={entity.spent_micros || 0}
            capMicros={entity.max_budget_micros}
            softCapMicros={entity.soft_budget_micros}
            label={`Budget for ${entity.name || entity.email || 'entity'}`}
            className="max-w-[120px]"
          />
        ) : null}
        {(entity.soft_budget_micros || entity.throttle_on_budget_exceeded || fbCount > 0) && (
          <div className="text-xs text-brand-muted space-x-1">
            {entity.soft_budget_micros ? <span>soft:{formatUSD(entity.soft_budget_micros)}</span> : null}
            {entity.throttle_on_budget_exceeded ? <span>throttle</span> : null}
            {fbCount > 0 ? <span>fb:{fbCount}</span> : null}
          </div>
        )}
        {softHit && <Badge variant="warning" size="sm">Soft Cap</Badge>}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-brand-title flex items-center gap-2"><Building2 className="w-5 h-5 text-accent-primary" />Organizations &amp; Teams</h1>
          <p className="text-xs text-brand-muted mt-0.5">Org: <code className="text-accent-primary font-mono">{activeOrgId}</code></p>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          {tab === 'orgs' && canManageOrgs && <button type="button" onClick={() => openM('org', { editOrgId: '', orgName: '', orgId: '', orgBudget: '', ...softInit(), selfServe: 'disabled', orgRpm: '', orgTpm: '', orgGuarantee: false, devSelfKeys: false, webhookUrl: '', expiryDays: '7, 1' })} className={`${BTN_PRIMARY} flex items-center gap-1`}><Plus className="w-3.5 h-3.5" aria-hidden="true" />New Org</button>}
          {tab === 'teams' && canWriteOrg && <button type="button" onClick={() => openM('team', { editTeamId: '', teamName: '', teamId: '', teamBudget: '', ...softInit(), teamRpm: '', teamTpm: '', teamConc: '', teamGuarantee: false, defMemBudget: '', defMemRpm: '', defMemTpm: '', defMemModels: '', teamModels: '', teamDeployments: '', teamMcp: INHERIT_ALLOW, teamMcpTools: INHERIT_ALLOW, teamA2a: INHERIT_ALLOW, teamApps: INHERIT_ALLOW, teamPerms: '', teamMinPrio: '', teamAllowedTags: '', active: true })} className={`${BTN_PRIMARY} flex items-center gap-1`}><Plus className="w-3.5 h-3.5" aria-hidden="true" />New Team</button>}
          {tab === 'users' && canWriteOrg && <button type="button" onClick={() => openM('user', { editUserId: '', email: '', userName: '', userId: '', userTeamId: '', oidcIssuer: '', oidcSubject: '', scimActive: true, userBudget: '', ...softInit(), role: 'developer', active: true })} className={`${BTN_PRIMARY} flex items-center gap-1`}><Plus className="w-3.5 h-3.5" aria-hidden="true" />New User</button>}
          {tab === 'policies' && canWriteOrg && <>
            <button type="button" onClick={() => setModal('sub')} className="px-3 py-1.5 rounded-md border border-accent-primary/30 text-accent-primary text-xs font-semibold whitespace-nowrap shrink-0">+ Provider Sub</button>
            <button type="button" onClick={() => setModal('policy')} className={BTN_PRIMARY}>+ Model Policy</button>
          </>}
        </div>
      </div>

      <div className="border-b border-border-subtle pb-2">
        <TabList
          idPrefix="orgs"
          ariaLabel="Organization management sections"
          variant="pill"
          activeTab={tab}
          onChange={setTab}
          tabs={[
            { id: 'orgs', label: `Orgs (${orgs.length})`, icon: <Building2 className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'teams', label: `Teams (${teams.length})`, icon: <Layers className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'projects', label: 'Projects', icon: <FolderKanban className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'users', label: `Users (${users.length})`, icon: <Users className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'access', label: 'Access Groups & Rules', icon: <Shield className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'jwt', label: 'JWT Mappings', icon: <KeyRound className="w-3.5 h-3.5" aria-hidden="true" /> },
            { id: 'policies', label: 'Subscriptions & Policies', icon: <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" /> },
          ]}
        />
      </div>

      {!!topErr && <ErrorAlert error={topErr} title="Operation failed" />}

      {tab === 'projects' && (
        <div {...tabPanelProps('orgs', 'projects')}>
          <Suspense fallback={<div className="text-xs text-brand-muted p-4">Loading Projects...</div>}>
            <ProjectsTab teams={teams} />
          </Suspense>
        </div>
      )}
      {tab === 'access' && (
        <div {...tabPanelProps('orgs', 'access')}>
          <Suspense fallback={<div className="text-xs text-brand-muted p-4">Loading Access Groups...</div>}>
            <AccessGroupsTab />
          </Suspense>
        </div>
      )}
      {tab === 'jwt' && (
        <div {...tabPanelProps('orgs', 'jwt')}>
          <Suspense fallback={<div className="text-xs text-brand-muted p-4">Loading JWT Mappings...</div>}>
            <JWTMappingsTab />
          </Suspense>
        </div>
      )}

      {(tab === 'orgs' || tab === 'teams' || tab === 'users') && (
        <div {...tabPanelProps('orgs', tab)} className={`${panel} overflow-x-auto`}>
          <table className="w-full text-left text-meta">
            <thead className="bg-surface-elevated border-b border-border-subtle text-brand-muted font-mono uppercase text-xs">
              <tr>
                {tab === 'orgs' && ['Name', 'ID', 'Budget', 'Spend', 'Reset', 'Status', 'Scope'].map((h) => <th key={h} scope="col" className={cell}>{h}</th>)}
                {tab === 'teams' && (canWriteTeam ? ['Team', 'ID', 'Budget', 'Spend', 'Status', 'Actions'] : ['Team', 'ID', 'Budget', 'Spend', 'Status']).map((h) => <th key={h} scope="col" className={cell}>{h}</th>)}
                {tab === 'users' && (canWriteOrg ? ['Email', 'Name', 'Team', 'Budget', 'Role', 'Status', 'Actions'] : ['Email', 'Name', 'Team', 'Budget', 'Role', 'Status']).map((h) => <th key={h} scope="col" className={cell}>{h}</th>)}
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {tab === 'orgs' && orgs.map((o) => (
                <tr key={o.id}>
                  <td className={`${cell} font-medium text-brand-title`}>{o.name}</td>
                  <td className={cell}><CopyChip value={o.id} label={`Org ID ${o.name}`} /></td>
                  <td className={cell}>{renderBudgetCell(o)}</td>
                  <td className={`${cell} font-mono tabular-nums text-status-success`}>{formatUSD(o.spent_micros)}</td>
                  <td className={`${cell} font-mono capitalize text-brand-muted`}>{o.budget_reset_period || 'monthly'}</td>
                  <td className={cell}><Badge variant={o.is_active ? 'success' : 'danger'}>{o.is_active ? 'Active' : 'Inactive'}</Badge></td>
                  <td className={cell}>
                    <div className="flex items-center gap-2">
                      {activeOrgId === o.id ? <Badge variant="info">Selected</Badge> : <button onClick={() => setActiveOrgId(o.id)} className="text-accent-primary hover:underline font-mono">Switch</button>}
                      {!isReadOnly && canWriteOrg && <button type="button" onClick={() => openM('org', { editOrgId: o.id, orgName: o.name, orgBudget: microsToUsdInput(o.max_budget_micros), ...softInit(o), reset: o.budget_reset_period || 'monthly', selfServe: o.self_serve_budget_policy || 'disabled', orgRpm: o.rpm_limit ? String(o.rpm_limit) : '', orgTpm: o.tpm_limit ? String(o.tpm_limit) : '', orgGuarantee: !!o.enforce_guaranteed_throughput, devSelfKeys: !!o.developer_self_serve_keys, webhookUrl: o.lifecycle_webhook_url || '', expiryDays: (o.key_expiry_alert_days || [7, 1]).join(', '), active: o.is_active })} className={icoBtn} aria-label={`Edit organization ${o.name}`} title="Edit"><Pencil className="w-3.5 h-3.5" aria-hidden="true" /></button>}
                    </div>
                  </td>
                </tr>
              ))}
              {tab === 'teams' && teams.map((t) => (
                <tr key={t.id}>
                  <td className={`${cell} font-medium text-brand-title`}>{t.name}</td>
                  <td className={cell}><CopyChip value={t.id} label={`Team ID ${t.name}`} /></td>
                  <td className={cell}>{renderBudgetCell(t)}</td>
                  <td className={`${cell} font-mono tabular-nums text-status-success`}>{formatUSD(t.spent_micros)}</td>
                  <td className={cell}><Badge variant={t.is_active ? 'success' : 'danger'}>{t.is_active ? 'Active' : 'Inactive'}</Badge></td>
                  {canWriteTeam && (
                    <td className={`${cell} flex items-center gap-1`}>
                      <button onClick={() => openM('members', { membersTeamId: t.id, membersTeamName: t.name, addUserIds: '', rmUserIds: '', memRole: 'developer', memBudget: '', memRpm: '', memTpm: '', memModels: '' })} className="px-1.5 py-0.5 text-xs font-mono text-accent-primary hover:underline" title="Sync members">Members</button>
                      {canWriteOrg && (
                        <>
                          <button type="button" onClick={() => openM('team', { editTeamId: t.id, teamName: t.name, teamBudget: microsToUsdInput(t.max_budget_micros), ...softInit(t), teamRpm: t.rpm_limit ? String(t.rpm_limit) : '', teamTpm: t.tpm_limit ? String(t.tpm_limit) : '', teamConc: t.max_concurrent_requests ? String(t.max_concurrent_requests) : '', teamGuarantee: !!t.enforce_guaranteed_throughput, defMemBudget: microsToUsdInput(t.default_member_max_budget_micros), defMemRpm: t.default_member_rpm_limit ? String(t.default_member_rpm_limit) : '', defMemTpm: t.default_member_tpm_limit ? String(t.default_member_tpm_limit) : '', defMemModels: (t.default_member_allowed_models || []).join(', '), teamModels: (t.allowed_models || []).join(', '), teamDeployments: (t.allowed_deployments || []).join(', '), teamMcp: initAllowState(t.allowed_mcp_servers), teamMcpTools: initAllowState(t.allowed_mcp_tools), teamA2a: initAllowState(t.allowed_a2a_agents), teamApps: initAllowState(t.allowed_client_apps), teamPerms: (t.team_member_permissions || []).join(', '), teamMinPrio: t.min_priority_rank ? String(t.min_priority_rank) : '', teamAllowedTags: (t.allowed_routing_tags || []).join(', '), active: t.is_active })} className={icoBtn} aria-label={`Edit team ${t.name}`} title="Edit"><Pencil className="w-3.5 h-3.5" aria-hidden="true" /></button>
                          <button
                            type="button"
                            onClick={() =>
                              setConfirmState({
                                title: 'Delete Team',
                                description: `Delete team "${t.name}"?`,
                                confirmLabel: 'Delete Team',
                                variant: 'danger',
                                run: () => delMut.mutate({ kind: 'teams', id: t.id }),
                              })
                            }
                            disabled={delMut.isPending}
                            className={icoBtn}
                            aria-label={`Delete team ${t.name}`}
                            title="Delete"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </>
                      )}
                    </td>
                  )}
                </tr>
              ))}
              {tab === 'users' && users.map((u) => {
                const locked = u.role === 'platform_admin' && !isPlatformAdmin;
                return (
                <tr key={u.id}>
                  <td className={`${cell} font-medium text-brand-title`}>{u.email}</td>
                  <td className={`${cell} text-brand-body`}>{u.name || '—'}</td>
                  <td className={`${cell} font-mono text-brand-muted`}>{u.team_id || '—'}</td>
                  <td className={cell}>{renderBudgetCell(u)}</td>
                  <td className={cell}><Badge variant="info">{u.role}</Badge></td>
                  <td className={cell}><Badge variant={u.is_active && u.scim_active !== false ? 'success' : 'danger'}>{!u.is_active ? 'Inactive' : u.scim_active === false ? 'SCIM Off' : 'Active'}</Badge></td>
                  {canWriteOrg && (
                    <td className={`${cell} flex items-center gap-1`}>
                      <button type="button" onClick={() => openM('user', { editUserId: u.id, email: u.email, userName: u.name || '', userTeamId: u.team_id || '', oidcIssuer: u.oidc_issuer || '', oidcSubject: u.oidc_subject || '', scimActive: u.scim_active !== false, userBudget: microsToUsdInput(u.max_budget_micros), ...softInit(u), role: u.role, active: u.is_active })} disabled={locked} className={icoBtn} aria-label={`Edit user ${u.email}`} title="Edit"><Pencil className="w-3.5 h-3.5" aria-hidden="true" /></button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmState({
                            title: 'Delete User',
                            description: `Delete user "${u.email}"?`,
                            confirmLabel: 'Delete User',
                            variant: 'danger',
                            run: () => delMut.mutate({ kind: 'users', id: u.id }),
                          })
                        }
                        disabled={delMut.isPending || locked}
                        className={icoBtn}
                        aria-label={`Delete user ${u.email}`}
                        title="Delete"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  )}
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {tab === 'policies' && (
        <div {...tabPanelProps('orgs', 'policies')} className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className={`${panel} p-4 space-y-2`}>
            <h2 className="text-sm font-semibold text-brand-title">Provider Subscriptions</h2>
            {subs.map((s) => (
              <div key={s.provider} className={rowCard}>
                <span className="font-mono font-semibold text-brand-title uppercase">{s.provider}</span>
                {canWriteOrg ? (
                  <button type="button" onClick={() => saveMut.mutate({ k: 'org-subscriptions', fn: () => adminApi.setOrgSubscription(adminKey, activeOrgId, { provider: s.provider, is_enabled: !s.is_enabled, auto_enable_new: s.auto_enable_new }) })}>
                    <Badge variant={s.is_enabled ? 'success' : 'danger'}>{s.is_enabled ? 'Enabled' : 'Disabled'}</Badge>
                  </button>
                ) : (
                  <Badge variant={s.is_enabled ? 'success' : 'danger'}>{s.is_enabled ? 'Enabled' : 'Disabled'}</Badge>
                )}
              </div>
            ))}
          </div>
          <div className={`${panel} p-4 space-y-2`}>
            <h2 className="text-sm font-semibold text-brand-title">Org Model Policies</h2>
            {pols.map((p) => (
              <div key={p.global_model_id} className={rowCard}>
                <span className="font-mono text-brand-body truncate mr-2">{p.global_model_id}</span>
                {canWriteOrg ? (
                  <button type="button" onClick={() => saveMut.mutate({ k: 'org-model-policies', fn: () => adminApi.setOrgModelPolicy(adminKey, activeOrgId, { global_model_id: p.global_model_id, is_enabled: !p.is_enabled }) })}>
                    <Badge variant={p.is_enabled ? 'success' : 'danger'}>{p.is_enabled ? 'Allowed' : 'Blocked'}</Badge>
                  </button>
                ) : (
                  <Badge variant={p.is_enabled ? 'success' : 'danger'}>{p.is_enabled ? 'Allowed' : 'Blocked'}</Badge>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <FormModal open={modal === 'org'} onClose={() => setModal(null)} title={f.editOrgId ? `Edit Org` : 'Create Org'} submitLabel={f.editOrgId ? 'Save' : 'Create'} pending={saveMut.isPending} error={formErr || saveMut.error} onSubmit={() => {
        try {
          const days = String(f.expiryDays || '').split(',').map((s) => parseInt(s.trim(), 10)).filter((n) => !isNaN(n) && n > 0);
          const body: Partial<Organization> = {
            ...(!f.editOrgId && f.orgId?.trim() && { id: f.orgId.trim() }),
            name: (f.orgName || '').trim(),
            budget_reset_period: f.reset,
            self_serve_budget_policy: f.selfServe as SelfServeBudgetPolicy,
            rpm_limit: f.orgRpm ? parseInt(f.orgRpm, 10) : 0,
            tpm_limit: f.orgTpm ? parseInt(f.orgTpm, 10) : 0,
            enforce_guaranteed_throughput: !!f.orgGuarantee,
            developer_self_serve_keys: !!f.devSelfKeys,
            lifecycle_webhook_url: (f.webhookUrl || '').trim(),
            key_expiry_alert_days: days,
            ...(f.editOrgId ? { is_active: !!f.active } : {}),
            ...budgetPatch('orgBudget', !!f.editOrgId),
          };
          saveMut.mutate({ k: 'orgs', pick: true, fn: () => f.editOrgId ? adminApi.updateOrg(adminKey, f.editOrgId, body) : adminApi.createOrg(adminKey, body) });
        } catch (err: any) { setFormErr(err?.message || 'Invalid fallbacks'); }
      }}>
        <Field label="Org Name *">
          <input id="org-view-orgName" name="orgName" required aria-label="Org Name" value={f.orgName || ''} onChange={(e) => set('orgName', e.target.value)} placeholder="Org Name *" className={INPUT_CLS} />
        </Field>
        {!f.editOrgId && txt('orgId', 'Org ID (optional)')}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          {txt('orgBudget', 'Max USD', 'number')}
          <Field label="Reset Period">
            <select id="org-view-reset" name="reset" aria-label="Budget reset period" value={f.reset} onChange={(e) => set('reset', e.target.value)} className={INPUT_CLS}><option value="daily">Daily</option><option value="monthly">Monthly</option><option value="never">Never</option></select>
          </Field>
          <Field label="Self-Serve Policy">
            <select id="org-view-selfServe" name="selfServe" aria-label="Self-serve budget policy" value={f.selfServe} onChange={(e) => set('selfServe', e.target.value)} className={INPUT_CLS} title="Self-serve">
              <option value="disabled">Disabled</option>
              <option value="lower_only">Lower Only</option>
              <option value="ceiling">Ceiling</option>
            </select>
          </Field>
        </div>
        <div className={g2}>
          {txt('orgRpm', 'RPM', 'number')}
          {txt('orgTpm', 'TPM', 'number')}
          {chk('orgGuarantee', 'Guaranteed Throughput')}
          {chk('devSelfKeys', 'Self-Serve Keys')}
          {f.editOrgId && chk('active', 'Active')}
          {txt('webhookUrl', 'Webhook URL')}
          {txt('expiryDays', 'Expiry Days')}
        </div>
        <SoftPolicyFields idPrefix="org-policy" f={f} set={set} />
      </FormModal>

      <FormModal open={modal === 'team'} onClose={() => setModal(null)} title={f.editTeamId ? `Edit Team (${f.editTeamId})` : 'Create Team'} submitLabel={f.editTeamId ? 'Save' : 'Create'} pending={saveMut.isPending} error={formErr || saveMut.error} onSubmit={() => {
        try {
          const isEdit = !!f.editTeamId;
          const defMemM = parseOptionalUsdToMicros(f.defMemBudget || '');
          const body: Partial<Team> = {
            org_id: activeOrgId,
            ...(!isEdit && f.teamId?.trim() && { id: f.teamId.trim() }),
            name: (f.teamName || '').trim(),
            rpm_limit: f.teamRpm ? parseInt(f.teamRpm, 10) : 0,
            tpm_limit: f.teamTpm ? parseInt(f.teamTpm, 10) : 0,
            max_concurrent_requests: f.teamConc ? parseInt(f.teamConc, 10) : 0,
            enforce_guaranteed_throughput: !!f.teamGuarantee,
            default_member_max_budget_micros: defMemM ?? 0,
            default_member_rpm_limit: f.defMemRpm ? parseInt(f.defMemRpm, 10) : 0,
            default_member_tpm_limit: f.defMemTpm ? parseInt(f.defMemTpm, 10) : 0,
            default_member_allowed_models: splitCSV(f.defMemModels),
            allowed_models: splitCSV(f.teamModels),
            allowed_deployments: splitCSV(f.teamDeployments),
            team_member_permissions: splitCSV(f.teamPerms),
            min_priority_rank: f.teamMinPrio ? Math.max(0, parseInt(f.teamMinPrio, 10) || 0) : 0,
            allowed_routing_tags: splitCSV(f.teamAllowedTags),
            ...budgetPatch('teamBudget', true),
            is_active: !!f.active,
          };
          const mcp = encodeAllowState(f.teamMcp || INHERIT_ALLOW, isEdit); if (mcp !== undefined) body.allowed_mcp_servers = mcp;
          const mcpTools = encodeAllowState(f.teamMcpTools || INHERIT_ALLOW, isEdit); if (mcpTools !== undefined) body.allowed_mcp_tools = mcpTools;
          const a2a = encodeAllowState(f.teamA2a || INHERIT_ALLOW, isEdit); if (a2a !== undefined) body.allowed_a2a_agents = a2a;
          const apps = encodeAllowState(f.teamApps || INHERIT_ALLOW, isEdit); if (apps !== undefined) body.allowed_client_apps = apps;
          saveMut.mutate({ k: 'teams', fn: () => isEdit ? adminApi.updateTeam(adminKey, f.editTeamId, body) : adminApi.createTeam(adminKey, body) });
        } catch (err: any) { setFormErr(err?.message || 'Invalid'); }
      }}>
        <Field label="Team Name *">
          <input id="org-view-teamName" name="teamName" required aria-label="Team Name" value={f.teamName || ''} onChange={(e) => set('teamName', e.target.value)} placeholder="Team Name *" className={INPUT_CLS} />
        </Field>
        <div className="grid grid-cols-3 gap-2">
          {!f.editTeamId && txt('teamId', 'Team ID')}
          {txt('teamBudget', 'Max USD', 'number')}
          {txt('teamRpm', 'Team RPM', 'number')}
          {txt('teamTpm', 'Team TPM', 'number')}
          {txt('teamConc', 'Max Conc', 'number')}
          {txt('defMemBudget', 'Member USD', 'number')}
          {txt('defMemRpm', 'Member RPM', 'number')}
          {txt('defMemTpm', 'Member TPM', 'number')}
        </div>
        <div className={g2}>
          {txt('teamModels', 'Allowed Models (csv)')}
          {txt('teamDeployments', 'Allowed Deployments (csv)')}
        </div>
        <div className={g2}>
          {txt('defMemModels', 'Default Member Models (csv)')}
          {txt('teamPerms', 'Member Perms (keys:create,keys:rotate,keys:revoke)')}
        </div>
        <div className={g2}>
          {txt('teamMinPrio', 'Min Priority Rank', 'number')}
          {txt('teamAllowedTags', 'Allowed Routing Tags')}
        </div>
        <Allowlist3StateField label="MCP Servers" state={f.teamMcp || INHERIT_ALLOW} onChange={(v) => set('teamMcp', v)} placeholder="github, jira" />
        <Allowlist3StateField label="MCP Tools" state={f.teamMcpTools || INHERIT_ALLOW} onChange={(v) => set('teamMcpTools', v)} placeholder="github:get_issue" />
        <Allowlist3StateField label="A2A Agents" state={f.teamA2a || INHERIT_ALLOW} onChange={(v) => set('teamA2a', v)} placeholder="code-reviewer" />
        <Allowlist3StateField label="Client Apps" state={f.teamApps || INHERIT_ALLOW} onChange={(v) => set('teamApps', v)} placeholder="cursor" />
        {chk('teamGuarantee', 'Guaranteed Throughput')}
        <SoftPolicyFields idPrefix="team-policy" f={f} set={set} />
        {f.editTeamId && chk('active', 'Active')}
      </FormModal>

      <FormModal open={modal === 'members'} onClose={() => setModal(null)} title={`Members: ${f.membersTeamName || f.membersTeamId}`} submitLabel="Sync" pending={saveMut.isPending} error={formErr || saveMut.error} onSubmit={() => {
        let mb: number | undefined;
        try {
          mb = parseOptionalUsdToMicros(f.memBudget || '');
        } catch (err: unknown) {
          setFormErr(err instanceof Error ? err.message : 'Invalid USD budget');
          return;
        }
        setFormErr(null);
        const models = splitCSV(f.memModels);
        saveMut.mutate({
          k: 'team-members',
          fn: () => adminApi.bulkSyncTeamMembers(adminKey, f.membersTeamId, {
            org_id: activeOrgId,
            members: splitCSV(f.addUserIds).map((user_id) => ({
              user_id,
              role: f.memRole || 'developer',
              ...(mb !== undefined ? { max_budget_micros: mb } : {}),
              ...(f.memRpm ? { rpm_limit: parseInt(f.memRpm, 10) } : {}),
              ...(f.memTpm ? { tpm_limit: parseInt(f.memTpm, 10) } : {}),
              ...(models.length > 0 ? { allowed_models: models } : {}),
            })),
            remove_user_ids: splitCSV(f.rmUserIds),
          }),
        });
      }}>
        {txt('addUserIds', 'Upsert User IDs (csv)')}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          <Field label="Role">
            <select id="org-view-memRole" name="memRole" aria-label="Member role" value={f.memRole || 'developer'} onChange={(e) => set('memRole', e.target.value)} className={INPUT_CLS}>
              {memberRoleOptions.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          {txt('memBudget', 'Cap USD', 'number')}
          {txt('memRpm', 'RPM', 'number')}
          {txt('memTpm', 'TPM', 'number')}
        </div>
        {txt('memModels', 'Member Allowed Models (csv)')}
        {txt('rmUserIds', 'Remove User IDs (csv)')}
        <div className="max-h-40 overflow-y-auto border border-border-subtle rounded p-2 text-xs space-y-1">
          {(membersQ.data?.data || []).map((m) => (
            <div key={m.user_id} className="flex items-center justify-between font-mono">
              <button
                type="button"
                className="text-left hover:text-accent-primary"
                title="Click to load member into editor"
                onClick={() => setF((p) => ({
                  ...p,
                  addUserIds: m.user_id,
                  memRole: m.role || 'developer',
                  memBudget: microsToUsdInput(m.max_budget_micros),
                  memRpm: m.rpm_limit ? String(m.rpm_limit) : '',
                  memTpm: m.tpm_limit ? String(m.tpm_limit) : '',
                  memModels: (m.allowed_models || []).join(', '),
                }))}
              >
                {m.user_id} ({m.role})
              </button>
              <span className="flex items-center gap-2">
                <span className="text-status-success">{formatUSD(m.spent_micros || 0)}</span>
                {canWriteTeam && (
                  <button
                    type="button"
                    onClick={() =>
                      setConfirmState({
                        title: 'Reset Member Spend',
                        description: `Reset tracked spend to $0.00 for member "${m.user_id}" in team "${f.membersTeamName}"?`,
                        confirmLabel: 'Reset Spend',
                        variant: 'warning',
                        run: () => {
                          adminApi
                            .resetTeamMemberSpend(adminKey, f.membersTeamId, m.user_id)
                            .then(() => inv('team-members'))
                            .catch((err: any) => setFormErr(err?.message || 'Failed to reset member spend'));
                        },
                      })
                    }
                    className="text-accent-primary"
                    title="Reset spend"
                  >
                    $0
                  </button>
                )}
              </span>
            </div>
          ))}
        </div>
      </FormModal>

      <FormModal open={modal === 'user'} onClose={() => setModal(null)} title={f.editUserId ? 'Edit User' : 'Create User'} submitLabel={f.editUserId ? 'Save' : 'Create'} pending={saveMut.isPending} error={formErr || saveMut.error} onSubmit={() => {
        try {
          const body: Partial<User> = {
            org_id: activeOrgId,
            email: (f.email || '').trim(),
            role: f.role,
            ...(!f.editUserId && f.userId?.trim() && { id: f.userId.trim() }),
            name: (f.userName || '').trim(),
            team_id: f.userTeamId || '',
            oidc_issuer: (f.oidcIssuer || '').trim(),
            oidc_subject: (f.oidcSubject || '').trim(),
            ...(f.editUserId ? { scim_active: !!f.scimActive } : {}),
            ...budgetPatch('userBudget', true),
            is_active: !!f.active,
          };
          saveMut.mutate({ k: 'users', fn: () => f.editUserId ? adminApi.updateUser(adminKey, f.editUserId, body) : adminApi.createUser(adminKey, body) });
        } catch (err: any) { setFormErr(err?.message || 'Invalid'); }
      }}>
        <Field label="Email *">
          <input id="org-view-email" name="email" type="email" required aria-label="Email" value={f.email || ''} onChange={(e) => set('email', e.target.value)} placeholder="Email *" className={INPUT_CLS} />
        </Field>
        <div className={g2}>
          {txt('userName', 'Name')}
          {!f.editUserId && txt('userId', 'User ID')}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <Field label="Team">
            <select id="org-view-userTeamId" name="userTeamId" aria-label="User team" value={f.userTeamId || ''} onChange={(e) => set('userTeamId', e.target.value)} className={INPUT_CLS}><option value="">No Team</option>{teams.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select>
          </Field>
          <Field label="Role">
            <select id="org-view-role" name="role" aria-label="User role" value={f.role} onChange={(e) => set('role', e.target.value)} className={INPUT_CLS}>{roleOptions.map((r) => <option key={r} value={r}>{r}</option>)}</select>
          </Field>
          {txt('userBudget', 'Max USD', 'number')}
        </div>
        <div className={g2}>
          {txt('oidcIssuer', 'OIDC Issuer')}
          {txt('oidcSubject', 'OIDC Subject')}
        </div>
        <SoftPolicyFields idPrefix="user-policy" f={f} set={set} />
        {f.editUserId && <div className={g2}>{chk('active', 'Active')}{chk('scimActive', 'SCIM Active')}</div>}
      </FormModal>

      <FormModal open={modal === 'sub'} onClose={() => setModal(null)} title="Provider Sub" pending={saveMut.isPending} error={saveMut.error} onSubmit={() => saveMut.mutate({ k: 'org-subscriptions', fn: () => adminApi.setOrgSubscription(adminKey, activeOrgId, { provider: f.subProv, is_enabled: f.subOn, auto_enable_new: f.subAuto }) })}>
        <Field label="Provider *">
          <input id="org-view-subProv" name="subProv" required aria-label="Provider" value={f.subProv} onChange={(e) => set('subProv', e.target.value)} placeholder="Provider" className={INPUT_CLS} />
        </Field>
        {chk('subOn', 'Enabled')}
        {chk('subAuto', 'Auto-enable')}
      </FormModal>

      <FormModal open={modal === 'policy'} onClose={() => setModal(null)} title="Model Policy" pending={saveMut.isPending} error={saveMut.error} onSubmit={() => saveMut.mutate({ k: 'org-model-policies', fn: () => adminApi.setOrgModelPolicy(adminKey, activeOrgId, { global_model_id: (f.polModel || '').trim(), is_enabled: f.polOn }) })}>
        {txt('polModel', 'Global Model ID')}
        {chk('polOn', 'Allow Model')}
      </FormModal>
      <ConfirmDialog
        open={!!confirmState}
        title={confirmState?.title || ''}
        description={confirmState?.description || ''}
        confirmLabel={confirmState?.confirmLabel || 'Confirm'}
        variant={confirmState?.variant || 'danger'}
        pending={delMut.isPending}
        onCancel={() => setConfirmState(null)}
        onConfirm={() => {
          if (confirmState) confirmState.run();
          setConfirmState(null);
        }}
      />
    </div>
  );
};
