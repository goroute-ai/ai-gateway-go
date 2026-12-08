import React, { useEffect, useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { useUrlParam } from '../hooks/useUrlState';
import { Modal, FormModal, Field, INPUT_CLS, MONO_INPUT_CLS, BTN_PRIMARY, THEAD_CLS } from '../components/common/Modal';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { CodeBlock } from '../components/common/CodeBlock';
import { TempBudgetModal } from '../components/common/TempBudgetModal';
import { Badge } from '../components/common/Badge';
import { ErrorAlert } from '../components/common/ErrorAlert';
import { CopyChip } from '../ui/CopyChip';
import { ProgressMeter } from '../ui/ProgressMeter';
import {
  Allowlist3StateField,
  INHERIT_ALLOW,
  encodeAllowState,
  initAllowState,
  parseCSVList,
} from '../components/common/Allowlist3State';
import {
  formatBudgetFallbacks,
  formatUSD,
  microsToUsdInput,
  parseBudgetFallbacks,
} from '../utils/budget';
import { parseOptionalUsdToMicros } from '../utils/money';
import { fromLocalDatetimeInput, toLocalDatetimeInput } from '../utils/datetime';
import type { VirtualKey, Role, BudgetResetPeriod, KeyType } from '../types';
import { Key, Plus, Pencil, RotateCw, AlertTriangle, Zap } from 'lucide-react';

const ROLES: Role[] = ['developer', 'service_account', 'team_admin', 'org_admin', 'org_viewer', 'viewer', 'platform_admin'];
const KEY_TYPES: Array<[KeyType, string]> = [
  ['default', 'default'],
  ['llm_api', 'llm_api'],
  ['management', 'management'],
  ['read_only', 'read_only'],
  ['service_account', 'service_account'],
];
const td = 'px-5 py-3';
const RESET_PERIODS: BudgetResetPeriod[] = ['daily', 'monthly', 'never'];

const fmtDuration = (sec?: number) => {
  if (!sec || sec <= 0) return 'Off';
  if (sec % 86400 === 0) return `${sec / 86400}d`;
  if (sec % 3600 === 0) return `${sec / 3600}h`;
  if (sec % 60 === 0) return `${sec / 60}m`;
  return `${sec}s`;
};

const KEY_STATUS_FILTERS = ['', 'active', 'revoked', 'expired'] as const;

type QuickstartLang = 'curl' | 'python' | 'ts' | 'anthropic' | 'env';

const QUICKSTART_TABS: ReadonlyArray<readonly [QuickstartLang, string]> = [
  ['curl', 'curl'],
  ['python', 'Python'],
  ['ts', 'TypeScript'],
  ['anthropic', 'Anthropic'],
  ['env', '.env'],
];

function buildKeyQuickstart(lang: QuickstartLang, origin: string, key: string): string {
  const base = origin.replace(/\/$/, '');
  if (lang === 'curl') {
    return `curl ${base}/v1/chat/completions \\\n  -H "Authorization: Bearer ${key}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}'`;
  }
  if (lang === 'python') {
    return `from openai import OpenAI\nclient = OpenAI(base_url="${base}/v1", api_key="${key}")\nresp = client.chat.completions.create(\n    model="gpt-4o-mini",\n    messages=[{"role": "user", "content": "Hello"}],\n)`;
  }
  if (lang === 'ts') {
    return `const res = await fetch("${base}/v1/chat/completions", {\n  method: "POST",\n  headers: { Authorization: "Bearer ${key}", "Content-Type": "application/json" },\n  body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "Hello" }] }),\n});`;
  }
  if (lang === 'anthropic') {
    return `curl ${base}/v1/messages \\\n  -H "x-api-key: ${key}" \\\n  -H "anthropic-version: 2023-06-01" \\\n  -H "Content-Type: application/json" \\\n  -d '{"model":"claude-sonnet-4-5","max_tokens":256,"messages":[{"role":"user","content":"Hello"}]}'`;
  }
  return `OPENAI_BASE_URL=${base}/v1\nOPENAI_API_KEY=${key}\nANTHROPIC_BASE_URL=${base}\nANTHROPIC_API_KEY=${key}`;
}

export const KeysView: React.FC<{ onNavigateToPlayground: () => void }> = ({ onNavigateToPlayground }) => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId, operator, setCapturedVirtualKey } = useAuth();
  const { isPlatformAdmin, canWriteOrg, canWriteTeam } = usePermissions();
  const roleOptions = useMemo(() => {
    if (isPlatformAdmin) return ROLES;
    if (canWriteOrg) return ROLES.filter((r) => r !== 'platform_admin');
    return ROLES.filter((r) => r === 'developer' || r === 'service_account' || r === 'team_admin');
  }, [isPlatformAdmin, canWriteOrg]);
  const qc = useQueryClient();

  const [showIssueModal, setShowIssueModal] = useState(false);
  const [editingKeyId, setEditingKeyId] = useState<string | null>(null);
  const [newKeySecret, setNewKeySecret] = useState<string | null>(null);
  const [newKeyGraceUntil, setNewKeyGraceUntil] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [rotateTarget, setRotateTarget] = useState<VirtualKey | null>(null);
  const [gracePeriodSec, setGracePeriodSec] = useState('3600');
  const [localGraceByKeyId, setLocalGraceByKeyId] = useState<Record<string, string>>({});
  const [boostTarget, setBoostTarget] = useState<VirtualKey | null>(null);
  const [searchQuery, setSearchQuery] = useUrlParam('q', '');
  const [debouncedSearch, setDebouncedSearch] = useState(searchQuery);
  const [statusFilter, setStatusFilter] = useUrlParam('status', '', KEY_STATUS_FILTERS);
  const [snippetLang, setSnippetLang] = useState<QuickstartLang>('curl');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedSearch(searchQuery), 250);
    return () => window.clearTimeout(id);
  }, [searchQuery]);
  const [pendingConfirm, setPendingConfirm] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    variant: 'danger' | 'warning';
    run: () => Promise<unknown>;
  } | null>(null);

  useEffect(() => {
    setSelectedIds([]);
  }, [activeOrgId, statusFilter, searchQuery]);

  const INIT_KF = {
    name: '', teamId: '', projectId: '', userId: '', role: 'developer' as Role, keyType: 'default' as KeyType,
    rotationIntervalSec: '0', keyRotationAt: '', expiresAt: '',
    maxBudgetUSD: '', softBudgetUSD: '', throttleOnBudget: false, budgetFallbacksText: '',
    budgetResetPeriod: 'monthly' as BudgetResetPeriod, rpmLimit: '', tpmLimit: '', mcpRpmLimit: '', maxConcurrent: '',
    maxIterations: '', sessionBudgetUSD: '', batchTokenLimit: '', canImpersonate: false,
    minPriorityRank: '', allowedRoutingTags: '',
    allowedModels: '', allowedDeployments: '', allowedEndpoints: '',
    mcpAllow: INHERIT_ALLOW, mcpToolsAllow: INHERIT_ALLOW, mcpToolsetsAllow: INHERIT_ALLOW, a2aAllow: INHERIT_ALLOW, clientAppAllow: INHERIT_ALLOW,
  };
  const [kf, setKf] = useState(INIT_KF);
  const setK = <K extends keyof typeof INIT_KF>(k: K, v: (typeof INIT_KF)[K]) => setKf((p) => ({ ...p, [k]: v }));
  const inp = (l: string, k: 'name' | 'expiresAt' | 'keyRotationAt' | 'allowedModels' | 'allowedDeployments' | 'allowedEndpoints' | 'maxBudgetUSD' | 'softBudgetUSD' | 'sessionBudgetUSD' | 'rpmLimit' | 'tpmLimit' | 'mcpRpmLimit' | 'maxConcurrent' | 'maxIterations' | 'batchTokenLimit' | 'minPriorityRank' | 'allowedRoutingTags', t = 'text', ph?: string, mono = true) => (
    <Field key={k} label={l}><input id={`key-form-${k}`} name={k} autoComplete="off" aria-label={l} type={t} min={t === 'number' ? '0' : undefined} step={ph?.includes('.') ? '0.01' : undefined} value={kf[k]} onChange={(e) => setK(k, e.target.value)} placeholder={ph} className={mono ? MONO_INPUT_CLS : INPUT_CLS} /></Field>
  );

  const { data: keysData, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'keys', sessionVersion, activeOrgId, statusFilter, debouncedSearch],
    queryFn: () => adminApi.listKeys(adminKey, {
      org_id: activeOrgId,
      ...(statusFilter ? { status: statusFilter } : {}),
      ...(debouncedSearch.trim() ? { search: debouncedSearch.trim() } : {}),
    }),
    enabled: isUnlocked,
  });
  const { data: teamsData } = useQuery({
    queryKey: ['admin', 'teams', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listTeams(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });
  const { data: projectsData } = useQuery({
    queryKey: ['admin', 'projects', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listProjects(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });
  const { data: usersData } = useQuery({
    queryKey: ['admin', 'users', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listUsers(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });
  const { data: auditData } = useQuery({
    queryKey: ['admin', 'audit-logs', sessionVersion, activeOrgId, 'keys-grace'],
    queryFn: () => adminApi.listAuditLogs(adminKey, activeOrgId || undefined, 100),
    enabled: isUnlocked && !!activeOrgId,
    staleTime: 15000,
  });

  const graceRevokeByKeyId = useMemo(() => {
    const out: Record<string, string> = {};
    const nowMs = Date.now();
    const logs = [...(auditData?.data || [])].sort(
      (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
    );
    for (const log of logs) {
      if (log.resource !== 'virtual_key' || !log.resource_id) continue;
      if (log.action === 'virtual_key.revoked') { delete out[log.resource_id]; continue; }
      if (log.action === 'virtual_key.rotated' || log.action === 'virtual_key.auto_rotated') {
        const exp = log.details?.deprecated_key_revoke_at;
        const iso = typeof exp === 'string' && exp
          ? exp
          : typeof log.details?.grace_period_seconds === 'number' && log.details.grace_period_seconds > 0
            ? new Date(new Date(log.created_at).getTime() + log.details.grace_period_seconds * 1000).toISOString()
            : null;
        if (iso && new Date(iso).getTime() > nowMs) out[log.resource_id] = iso;
        else delete out[log.resource_id];
      }
    }
    for (const [kid, iso] of Object.entries(localGraceByKeyId)) {
      if (new Date(iso).getTime() > nowMs) out[kid] = iso;
    }
    return out;
  }, [auditData, localGraceByKeyId]);

  const issueMutation = useMutation({
    mutationFn: (data: Partial<VirtualKey>) =>
      editingKeyId ? adminApi.updateKey(adminKey, editingKeyId, data) : adminApi.issueKey(adminKey, data),
    onSuccess: (resKey) => {
      qc.invalidateQueries({ queryKey: ['admin', 'keys', sessionVersion] });
      setShowIssueModal(false);
      setEditingKeyId(null);
      if (resKey.raw_key) {
        setNewKeySecret(resKey.raw_key);
        setNewKeyGraceUntil(null);
        setCapturedVirtualKey(resKey.raw_key);
      }
      resetForm();
    },
  });

  const invKeys = () => qc.invalidateQueries({ queryKey: ['admin', 'keys', sessionVersion] });
  const actionMut = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => { setSelectedIds([]); invKeys(); },
  });

  const runRotate = (keyId: string, graceSec: number) =>
    actionMut.mutate(async () => {
      const rotatedKey = await adminApi.rotateKey(adminKey, keyId, { org_id: activeOrgId, grace_period_seconds: graceSec });
      qc.invalidateQueries({ queryKey: ['admin', 'audit-logs', sessionVersion] });
      const graceUntil = graceSec > 0 ? new Date(Date.now() + graceSec * 1000).toISOString() : null;
      setLocalGraceByKeyId((p) => { const n = { ...p }; if (graceUntil) n[keyId] = graceUntil; else delete n[keyId]; return n; });
      setRotateTarget(null);
      if (rotatedKey.raw_key) {
        setNewKeySecret(rotatedKey.raw_key);
        setNewKeyGraceUntil(graceUntil);
        setCapturedVirtualKey(rotatedKey.raw_key);
      }
      return rotatedKey;
    });

  const resetForm = () => {
    setFormError(null);
    const defaultTeamId = !canWriteOrg ? (operator?.team_id || teamsData?.data?.[0]?.id || '') : '';
    setKf({ ...INIT_KF, teamId: defaultTeamId });
  };

  const openEditModal = (k: VirtualKey) => {
    issueMutation.reset();
    setFormError(null);
    setEditingKeyId(k.id);
    setKf({
      name: k.name, teamId: k.team_id || '', projectId: k.project_id || '', userId: k.user_id || '',
      role: k.role || 'developer', keyType: k.key_type || 'default',
      rotationIntervalSec: k.rotation_interval_sec ? String(k.rotation_interval_sec) : '0',
      keyRotationAt: toLocalDatetimeInput(k.key_rotation_at),
      expiresAt: toLocalDatetimeInput(k.expires_at),
      maxBudgetUSD: microsToUsdInput(k.max_budget_micros),
      softBudgetUSD: microsToUsdInput(k.soft_budget_micros),
      throttleOnBudget: !!k.throttle_on_budget_exceeded,
      budgetFallbacksText: formatBudgetFallbacks(k.budget_fallbacks),
      budgetResetPeriod: k.budget_reset_period || 'monthly',
      rpmLimit: k.rpm_limit ? String(k.rpm_limit) : '',
      tpmLimit: k.tpm_limit ? String(k.tpm_limit) : '',
      mcpRpmLimit: k.mcp_rpm_limit ? String(k.mcp_rpm_limit) : '',
      maxConcurrent: k.max_concurrent_requests ? String(k.max_concurrent_requests) : '',
      maxIterations: k.max_iterations ? String(k.max_iterations) : '',
      sessionBudgetUSD: microsToUsdInput(k.max_budget_per_session_micros),
      batchTokenLimit: k.batch_enqueued_token_limit ? String(k.batch_enqueued_token_limit) : '',
      canImpersonate: !!k.can_impersonate,
      minPriorityRank: k.min_priority_rank ? String(k.min_priority_rank) : '',
      allowedRoutingTags: (k.allowed_routing_tags || []).join(', '),
      allowedModels: (k.allowed_models || []).join(', '),
      allowedDeployments: (k.allowed_deployments || []).join(', '),
      allowedEndpoints: (k.allowed_endpoints || []).join(', '),
      mcpAllow: initAllowState(k.allowed_mcp_servers),
      mcpToolsAllow: initAllowState(k.allowed_mcp_tools),
      mcpToolsetsAllow: initAllowState(k.allowed_mcp_toolsets),
      a2aAllow: initAllowState(k.allowed_a2a_agents),
      clientAppAllow: initAllowState(k.allowed_client_apps),
    });
    setShowIssueModal(true);
  };

  const handleIssueSubmit = () => {
    if (!kf.name.trim()) return;
    setFormError(null);
    let fb: Record<string, string[]> = {};
    try { fb = parseBudgetFallbacks(kf.budgetFallbacksText); }
    catch (err: any) { setFormError(err?.message || 'Invalid fallbacks'); return; }

    const isEdit = !!editingKeyId;
    let sessM: number | undefined;
    let maxM: number | undefined;
    let softM: number | undefined;
    try {
      sessM = parseOptionalUsdToMicros(kf.sessionBudgetUSD);
      maxM = parseOptionalUsdToMicros(kf.maxBudgetUSD);
      softM = parseOptionalUsdToMicros(kf.softBudgetUSD);
    } catch (err: unknown) {
      setFormError(err instanceof Error ? err.message : 'Invalid USD budget value');
      return;
    }
    const payload: Partial<VirtualKey> = {
      org_id: activeOrgId, name: kf.name.trim(), team_id: kf.teamId.trim(), project_id: kf.projectId.trim(), user_id: kf.userId.trim(),
      role: kf.role, key_type: kf.keyType, rotation_interval_sec: Math.max(0, parseInt(kf.rotationIntervalSec, 10) || 0),
      budget_reset_period: kf.budgetResetPeriod, throttle_on_budget_exceeded: kf.throttleOnBudget,
      rpm_limit: kf.rpmLimit ? parseInt(kf.rpmLimit, 10) : 0,
      tpm_limit: kf.tpmLimit ? parseInt(kf.tpmLimit, 10) : 0,
      mcp_rpm_limit: kf.mcpRpmLimit ? parseInt(kf.mcpRpmLimit, 10) : 0,
      max_concurrent_requests: kf.maxConcurrent ? parseInt(kf.maxConcurrent, 10) : 0,
      max_iterations: kf.maxIterations ? parseInt(kf.maxIterations, 10) : 0,
      max_budget_per_session_micros: sessM ?? 0,
      batch_enqueued_token_limit: kf.batchTokenLimit ? parseInt(kf.batchTokenLimit, 10) : 0,
      can_impersonate: kf.canImpersonate,
      min_priority_rank: kf.minPriorityRank ? Math.max(0, parseInt(kf.minPriorityRank, 10) || 0) : 0,
      allowed_routing_tags: kf.allowedRoutingTags.trim() ? parseCSVList(kf.allowedRoutingTags) : [],
      allowed_models: kf.allowedModels.trim() ? parseCSVList(kf.allowedModels) : [],
      allowed_deployments: kf.allowedDeployments.trim() ? parseCSVList(kf.allowedDeployments) : [],
    };
    const keyRotationIso = fromLocalDatetimeInput(kf.keyRotationAt);
    if (keyRotationIso) payload.key_rotation_at = keyRotationIso;
    const expiresIso = fromLocalDatetimeInput(kf.expiresAt);
    if (expiresIso) payload.expires_at = expiresIso;
    if (maxM !== undefined) payload.max_budget_micros = maxM; else if (isEdit) payload.max_budget_micros = 0;
    if (softM !== undefined) payload.soft_budget_micros = softM; else if (isEdit) payload.soft_budget_micros = 0;
    if (Object.keys(fb).length > 0 || isEdit) payload.budget_fallbacks = fb;
    if (kf.allowedEndpoints.trim() || isEdit) payload.allowed_endpoints = kf.allowedEndpoints.trim() ? parseCSVList(kf.allowedEndpoints) : [];
    const mcpVal = encodeAllowState(kf.mcpAllow, isEdit); if (mcpVal !== undefined) payload.allowed_mcp_servers = mcpVal;
    const mcpToolsVal = encodeAllowState(kf.mcpToolsAllow, isEdit); if (mcpToolsVal !== undefined) payload.allowed_mcp_tools = mcpToolsVal;
    const mcpToolsetsVal = encodeAllowState(kf.mcpToolsetsAllow, isEdit); if (mcpToolsetsVal !== undefined) payload.allowed_mcp_toolsets = mcpToolsetsVal;
    const a2aVal = encodeAllowState(kf.a2aAllow, isEdit); if (a2aVal !== undefined) payload.allowed_a2a_agents = a2aVal;
    const appVal = encodeAllowState(kf.clientAppAllow, isEdit); if (appVal !== undefined) payload.allowed_client_apps = appVal;
    issueMutation.mutate(payload);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-brand-title tracking-tight">Virtual API Keys</h1>
          <p className="text-xs text-brand-muted mt-1">Keys, budgets &amp; limits</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button type="button" onClick={() => refetch()} className="px-3 py-1.5 rounded-lg border border-border-subtle bg-surface-elevated text-xs text-brand-body whitespace-nowrap shrink-0">Refresh</button>
          {canWriteTeam && (
            <button type="button" onClick={() => { issueMutation.reset(); setEditingKeyId(null); resetForm(); setShowIssueModal(true); }} className={`${BTN_PRIMARY} flex items-center gap-1.5`}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" /><span>Issue Key</span>
            </button>
          )}
        </div>
      </div>

      {isError && <ErrorAlert error={error} title="Failed to load virtual keys" onRetry={() => refetch()} />}
      {actionMut.isError && <ErrorAlert error={actionMut.error} title="Key action failed" />}

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <input id="keys-search" name="keysSearch" aria-label="Search virtual keys" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Search..." className={`${INPUT_CLS} w-40`} />
          <select id="keys-status-filter" name="keysStatusFilter" aria-label="Filter virtual keys by status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as (typeof KEY_STATUS_FILTERS)[number])} className={`${INPUT_CLS} w-40`}>
            {[['', 'All'], ['active', 'Active'], ['revoked', 'Blocked'], ['expired', 'Expired']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </div>
        {canWriteTeam && selectedIds.length > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-brand-muted font-mono">{selectedIds.length}</span>
            {([
              ['Block', false, 'text-status-danger'],
              ...(canWriteOrg ? ([['Unblock', true, 'text-status-success']] as const) : []),
            ] as const).map(([lbl, act, cls]) => (
              <button
                key={lbl}
                type="button"
                onClick={() => {
                  if (!act) {
                    const count = selectedIds.length;
                    const idsToBlock = [...selectedIds];
                    setPendingConfirm({
                      title: 'Block Selected Keys',
                      description: `Block ${count} selected virtual ${count === 1 ? 'key' : 'keys'}? Active requests using these keys will be rejected immediately.`,
                      confirmLabel: `Block ${count} ${count === 1 ? 'Key' : 'Keys'}`,
                      variant: 'danger',
                      run: () => adminApi.bulkUpdateKeys(adminKey, { org_id: activeOrgId, key_ids: idsToBlock, is_active: false }),
                    });
                  } else {
                    actionMut.mutate(() => adminApi.bulkUpdateKeys(adminKey, { org_id: activeOrgId, key_ids: selectedIds, is_active: true }));
                  }
                }}
                disabled={actionMut.isPending}
                className={`px-2 py-1 rounded border border-border-subtle ${cls}`}
              >
                {lbl}
              </button>
            ))}
            <button onClick={() => setSelectedIds([])} className="text-brand-muted">Clear</button>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-border-subtle bg-surface-base/90 overflow-x-auto">
        <table className="w-full text-left text-meta">
          <thead className={THEAD_CLS}>
            <tr>
              {canWriteTeam && (
                <th scope="col" className="px-3 py-3 w-8">
                  <input
                    id="keys-select-all"
                    name="selectAllKeys"
                    type="checkbox"
                    aria-label="Select all virtual keys"
                    checked={!!keysData?.data?.length && selectedIds.length === keysData.data.length}
                    onChange={(e) => setSelectedIds(e.target.checked ? (keysData?.data || []).map((k) => k.id) : [])}
                  />
                </th>
              )}
              {['Key', 'Prefix', 'Budget', 'Limits', 'Models', 'Status'].map((h) => (
                <th key={h} scope="col" className={td}>{h}</th>
              ))}
              {canWriteTeam && <th scope="col" className={`${td} text-right`}>Actions</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle/40">
            {isLoading ? (
              <tr><td colSpan={canWriteTeam ? 8 : 6} className="px-6 py-8 text-center text-brand-muted">Loading...</td></tr>
            ) : keysData?.data?.length ? keysData.data.map((k) => {
              const isRevoked = !k.is_active || !!k.revoked_at;
              const graceIso = k.deprecated_key_revoke_at || graceRevokeByKeyId[k.id];
              const hasBoost = !!k.temp_budget_increase_micros && k.temp_budget_increase_micros > 0 && !!k.temp_budget_expires_at && new Date(k.temp_budget_expires_at).getTime() > Date.now();
              const softHit = !!k.soft_budget_micros && k.soft_budget_micros > 0 && (k.spent_micros ?? 0) >= k.soft_budget_micros;
              const isChecked = selectedIds.includes(k.id);
              return (
                <tr key={k.id} className="hover:bg-surface-hover/30 transition-colors">
                  {canWriteTeam && (
                    <td className="px-3 py-3">
                      <input
                        id={`keys-select-${k.id}`}
                        name={`selectKey_${k.id}`}
                        type="checkbox"
                        aria-label={`Select key ${k.name}`}
                        checked={isChecked}
                        onChange={(e) => setSelectedIds((p) => e.target.checked ? [...p, k.id] : p.filter((x) => x !== k.id))}
                      />
                    </td>
                  )}
                  <td className={`${td} font-medium text-brand-title`}>
                    <div className="flex items-center gap-2 flex-wrap">
                      <Key className="w-3.5 h-3.5 text-accent-primary shrink-0" aria-hidden="true" />
                      <span>{k.name}</span>
                      <Badge variant="info" size="sm">{k.key_type || 'default'}</Badge>
                    </div>
                    <div className="flex items-center gap-2 flex-wrap mt-1 text-xs font-mono text-brand-muted">
                      <CopyChip value={k.id} label={`Key ID ${k.name}`} truncateAt={14} />
                      {k.team_id && <span>team:{(teamsData?.data || []).find((t) => t.id === k.team_id)?.name || k.team_id}</span>}
                      {k.user_id && <span>user:{(usersData?.data || []).find((u) => u.id === k.user_id)?.email || k.user_id}</span>}
                      {k.expires_at && <span>exp:{new Date(k.expires_at).toLocaleDateString()}</span>}
                    </div>
                  </td>
                  <td className={`${td} font-mono text-brand-body`}>
                    <span className="bg-surface-code px-2 py-0.5 rounded border border-border-subtle">{k.key_prefix}••••</span>
                    {(k.rotation_interval_sec || k.key_rotation_at) && (
                      <div className="text-xs text-brand-muted mt-1">
                        {k.rotation_interval_sec ? `Every ${fmtDuration(k.rotation_interval_sec)}` : 'Scheduled'}{k.key_rotation_at ? ` · ${new Date(k.key_rotation_at).toLocaleDateString()}` : ''}
                      </div>
                    )}
                  </td>
                  <td className={`${td} font-mono tabular-nums space-y-1`}>
                    <div className="text-brand-title font-semibold">{formatUSD(k.spent_micros, 4)}</div>
                    <div className="text-xs text-brand-muted">{k.max_budget_micros ? `Cap: ${formatUSD(k.max_budget_micros)}` : 'Unlimited'}</div>
                    {k.max_budget_micros ? (
                      <ProgressMeter
                        spentMicros={k.spent_micros ?? 0}
                        capMicros={k.max_budget_micros}
                        softCapMicros={k.soft_budget_micros}
                        tempBoostMicros={hasBoost ? k.temp_budget_increase_micros : 0}
                        label={`Budget for ${k.name}`}
                        className="max-w-[120px]"
                      />
                    ) : null}
                    {hasBoost && <div className="text-xs text-accent-primary">+{formatUSD(k.temp_budget_increase_micros)} until {new Date(k.temp_budget_expires_at!).toLocaleTimeString()}</div>}
                    {softHit && <div className="mt-1"><Badge variant="warning" size="sm">Soft Cap</Badge></div>}
                    {(k.throttle_on_budget_exceeded || (k.budget_fallbacks && Object.keys(k.budget_fallbacks).length > 0)) && (
                      <div className="text-xs text-brand-muted">{k.throttle_on_budget_exceeded ? 'Throttle ' : ''}{k.budget_fallbacks && Object.keys(k.budget_fallbacks).length > 0 ? `FB(${Object.keys(k.budget_fallbacks).length})` : ''}</div>
                    )}
                  </td>
                  <td className={`${td} font-mono text-xs text-brand-muted`}>
                    <div>RPM:{k.rpm_limit ?? '∞'} TPM:{k.tpm_limit ? k.tpm_limit.toLocaleString() : '∞'}</div>
                  </td>
                  <td className={td}>
                    {k.allowed_models?.length ? <div className="flex flex-wrap gap-1 max-w-xs">{k.allowed_models.map((m) => <Badge key={m} size="sm">{m}</Badge>)}</div> : <span className="text-brand-muted font-mono text-xs">All</span>}
                  </td>
                  <td className={`${td} space-y-1`}>
                    <Badge variant={isRevoked ? 'danger' : 'success'} size="sm">{isRevoked ? 'Revoked' : 'Active'}</Badge>
                    {!isRevoked && graceIso && (
                      <div className="text-xs font-mono">
                        <Badge variant="warning" size="sm">Grace</Badge>
                        <div className="text-brand-muted mt-0.5">{new Date(graceIso).toLocaleTimeString()}</div>
                      </div>
                    )}
                  </td>
                  {canWriteTeam && (
                    <td className={`${td} text-right`}>
                      <div className="inline-flex items-center gap-1">
                        {!isRevoked ? (
                          <>
                            <button type="button" onClick={() => openEditModal(k)} className="text-brand-muted p-1" aria-label={`Edit key ${k.name}`} title="Edit"><Pencil className="w-3.5 h-3.5" aria-hidden="true" /></button>
                            {canWriteOrg && (
                              <button type="button" onClick={() => setBoostTarget(k)} className="text-brand-muted p-1" aria-label={`Temporary budget boost for ${k.name}`} title="Temp budget"><Zap className="w-3.5 h-3.5" aria-hidden="true" /></button>
                            )}
                            <button type="button" onClick={() => { actionMut.reset(); setRotateTarget(k); setGracePeriodSec('3600'); }} className="text-brand-muted p-1" aria-label={`Rotate key ${k.name}`} title="Rotate"><RotateCw className="w-3.5 h-3.5" aria-hidden="true" /></button>
                            <button
                              type="button"
                              onClick={() =>
                                setPendingConfirm({
                                  title: 'Reset Key Spend',
                                  description: `Reset tracked spend to $0.00 for "${k.name}"?`,
                                  confirmLabel: 'Reset Spend',
                                  variant: 'warning',
                                  run: () => adminApi.resetKeySpend(adminKey, k.id),
                                })
                              }
                              className="text-brand-muted px-1 font-mono text-xs"
                              title="Reset spend"
                            >
                              $0
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setPendingConfirm({
                                  title: 'Block Virtual Key',
                                  description: `Block "${k.name}"? Requests authenticated with this key will fail immediately.`,
                                  confirmLabel: 'Block Key',
                                  variant: 'danger',
                                  run: async () => {
                                    const r = await adminApi.blockKey(adminKey, k.id, 'revoked');
                                    setLocalGraceByKeyId((p) => { const n = { ...p }; delete n[k.id]; return n; });
                                    return r;
                                  },
                                })
                              }
                              disabled={actionMut.isPending}
                              className="text-status-danger px-1 text-xs"
                              title="Block"
                            >
                              Block
                            </button>
                          </>
                        ) : canWriteOrg ? (
                          <button type="button" onClick={() => actionMut.mutate(() => adminApi.unblockKey(adminKey, k.id))} disabled={actionMut.isPending} className="text-status-success px-1 text-xs">Unblock</button>
                        ) : null}
                      </div>
                    </td>
                  )}
                </tr>
              );
            }) : (
              <tr><td colSpan={canWriteTeam ? 8 : 6} className="px-6 py-8 text-center text-brand-muted">None for {activeOrgId}.</td></tr>
            )}
          </tbody>
        </table>
      </div>

      <FormModal
        open={showIssueModal}
        onClose={() => { setShowIssueModal(false); setEditingKeyId(null); }}
        title={editingKeyId ? 'Edit Key' : 'Issue Key'}
        maxWidth="lg"
        onSubmit={handleIssueSubmit}
        pending={issueMutation.isPending}
        disabled={!kf.name.trim()}
        submitLabel={editingKeyId ? 'Save' : 'Issue'}
        busyLabel={editingKeyId ? 'Saving...' : 'Issuing...'}
      >
        {formError && <ErrorAlert error={formError} title="Validation Error" />}
        {issueMutation.isError && <ErrorAlert error={issueMutation.error} title={editingKeyId ? 'Update failed' : 'Issue failed'} />}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {inp('Key Name *', 'name', 'text', 'production-backend', false)}
          <Field label="Key Type"><select id="key-form-keyType" name="keyType" aria-label="Key Type" value={kf.keyType} onChange={(e) => setK('keyType', e.target.value as KeyType)} className={INPUT_CLS}>{KEY_TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <Field label="Team">
            <select
              id="key-form-teamId"
              name="teamId"
              aria-label="Team"
              value={kf.teamId}
              onChange={(e) => {
                const nextTeamId = e.target.value;
                setKf((p) => ({
                  ...p,
                  teamId: nextTeamId,
                  projectId:
                    p.projectId &&
                    (projectsData?.data || []).some(
                      (proj) => proj.id === p.projectId && (!nextTeamId || proj.team_id === nextTeamId)
                    )
                      ? p.projectId
                      : '',
                }));
              }}
              className={INPUT_CLS}
            >
              {canWriteOrg && <option value="">Org-wide</option>}
              {(teamsData?.data || []).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </Field>
          <Field label="Project"><select id="key-form-projectId" name="projectId" aria-label="Project" value={kf.projectId} onChange={(e) => setK('projectId', e.target.value)} className={INPUT_CLS}><option value="">None</option>{(projectsData?.data || []).filter((p) => !kf.teamId || p.team_id === kf.teamId).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
          <Field label="User"><select id="key-form-userId" name="userId" aria-label="User" value={kf.userId} onChange={(e) => setK('userId', e.target.value)} className={INPUT_CLS}><option value="">Unassigned</option>{(usersData?.data || []).map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}</select></Field>
          {inp('Expires At', 'expiresAt', 'datetime-local')}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
          <div className="sm:col-span-3">
            <Field label="Role"><select id="key-form-role" name="role" aria-label="Role" value={kf.role} onChange={(e) => setK('role', e.target.value as Role)} className={INPUT_CLS}>{roleOptions.map((r) => <option key={r} value={r}>{r}</option>)}</select></Field>
          </div>
          <div className="sm:col-span-5">
            <Field label="Rotation (sec)">
              <div className="flex gap-1.5">
                <input id="key-form-rotationIntervalSec" name="rotationIntervalSec" aria-label="Rotation interval in seconds" type="number" min="0" value={kf.rotationIntervalSec} onChange={(e) => setK('rotationIntervalSec', e.target.value)} className={`${MONO_INPUT_CLS} flex-1 min-w-0`} />
                <select id="key-form-rotationPreset" name="rotationPreset" aria-label="Rotation interval preset" value="" onChange={(e) => { if (e.target.value) setK('rotationIntervalSec', e.target.value); }} className="bg-surface-input border border-border-strong rounded-lg px-2 py-2 text-xs text-brand-body focus:border-accent-primary w-20 shrink-0">
                  <option value="">Set</option><option value="0">Off</option><option value="86400">1d</option><option value="604800">7d</option><option value="2592000">30d</option>
                </select>
              </div>
            </Field>
          </div>
          <div className="sm:col-span-4">
            {inp('Next Rotation', 'keyRotationAt', 'datetime-local')}
          </div>
        </div>
        <div className="space-y-3 pt-1">
          <div className="text-xs font-semibold uppercase tracking-wider text-brand-muted border-b border-border-subtle pb-1">
            Budgets &amp; Rate Limits
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {inp('Cap ($)', 'maxBudgetUSD', 'number', '50.00')}
            {inp('Soft ($)', 'softBudgetUSD', 'number', '40.00')}
            <Field label="Reset"><select id="key-form-budgetResetPeriod" name="budgetResetPeriod" aria-label="Budget Reset Period" value={kf.budgetResetPeriod} onChange={(e) => setK('budgetResetPeriod', e.target.value as BudgetResetPeriod)} className={INPUT_CLS}>{RESET_PERIODS.map((p) => <option key={p} value={p}>{p}</option>)}</select></Field>
            <label htmlFor="key-form-throttleOnBudget" className="flex items-end pb-2 gap-1.5 text-xs"><input id="key-form-throttleOnBudget" name="throttleOnBudget" type="checkbox" checked={kf.throttleOnBudget} onChange={(e) => setK('throttleOnBudget', e.target.checked)} />Throttle</label>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {inp('RPM', 'rpmLimit', 'number')}{inp('TPM', 'tpmLimit', 'number')}{inp('MCP RPM', 'mcpRpmLimit', 'number')}{inp('Conc', 'maxConcurrent', 'number')}
          </div>
        </div>
        <details className="rounded-lg border border-border-subtle bg-surface-elevated/30 p-3 space-y-3">
          <summary className="text-xs font-semibold text-brand-title cursor-pointer select-none">
            Advanced Routing, Agentic Allowlists &amp; Fallbacks
          </summary>
          <div className="space-y-3 pt-2">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {inp('Session Cap ($)', 'sessionBudgetUSD', 'number', '5.00')}
              {inp('Max Iters', 'maxIterations', 'number')}
              {inp('Batch Tok Limit', 'batchTokenLimit', 'number')}
              {isPlatformAdmin && (
                <label htmlFor="key-form-canImpersonate" className="flex items-end pb-2 gap-1.5 text-xs"><input id="key-form-canImpersonate" name="canImpersonate" type="checkbox" checked={kf.canImpersonate} onChange={(e) => setK('canImpersonate', e.target.checked)} />Can Impersonate</label>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              {inp('Models', 'allowedModels', 'text', 'fast, openai/gpt-4o')}
              {inp('Deployments', 'allowedDeployments', 'text', 'dep-eu-1')}
              {inp('Endpoints', 'allowedEndpoints', 'text', '/v1/*')}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {inp('Min Priority Rank', 'minPriorityRank', 'number', '0')}{inp('Allowed Routing Tags', 'allowedRoutingTags', 'text', 'tier:*, eu')}
            </div>
            {([
              ['MCP Servers', 'mcpAllow', 'github, jira'],
              ['MCP Tools', 'mcpToolsAllow', 'github:get_issue, jira:*'],
              ['MCP Toolsets', 'mcpToolsetsAllow', 'gh-ops'],
              ['A2A Agents', 'a2aAllow', 'agent_1'],
              ['Client Apps', 'clientAppAllow', 'cursor'],
            ] as const).map(([l, k, ph]) => (
              <Allowlist3StateField key={l} label={l} state={kf[k]} onChange={(v) => setK(k, v)} placeholder={ph} />
            ))}
            <Field label="Fallbacks">
              <textarea id="key-form-budgetFallbacks" name="budgetFallbacks" aria-label="Budget Fallbacks" rows={2} value={kf.budgetFallbacksText} onChange={(e) => setK('budgetFallbacksText', e.target.value)} placeholder="gpt-4o: gpt-4o-mini" className={MONO_INPUT_CLS} />
            </Field>
          </div>
        </details>
      </FormModal>

      <FormModal open={!!rotateTarget} onClose={() => setRotateTarget(null)} title={`Rotate: ${rotateTarget?.name || ''}`} onSubmit={() => { if (rotateTarget) runRotate(rotateTarget.id, Math.max(0, parseInt(gracePeriodSec, 10) || 0)); }} pending={actionMut.isPending} submitLabel="Rotate">
        {actionMut.isError && <ErrorAlert error={actionMut.error} title="Rotation failed" />}
        <Field label="Grace (s)"><input id="key-rotate-grace-period" name="gracePeriodSec" aria-label="Grace period in seconds" type="number" min="0" value={gracePeriodSec} onChange={(e) => setGracePeriodSec(e.target.value)} className={MONO_INPUT_CLS} /></Field>
        <div className="flex gap-1.5">
          {[['0', '0s'], ['300', '5m'], ['3600', '1h'], ['86400', '24h']].map(([v, l]) => (
            <button key={v} type="button" onClick={() => setGracePeriodSec(v)} className={`px-2 py-1 rounded text-xs font-mono border ${gracePeriodSec === v ? 'bg-accent-soft text-accent-primary border-accent-primary/30' : 'bg-surface-elevated text-brand-muted border-border'}`}>{l}</button>
          ))}
        </div>
      </FormModal>

      <TempBudgetModal target={boostTarget} onClose={() => setBoostTarget(null)} />

      <ConfirmDialog
        open={!!pendingConfirm}
        title={pendingConfirm?.title || ''}
        description={pendingConfirm?.description || ''}
        confirmLabel={pendingConfirm?.confirmLabel || 'Confirm'}
        variant={pendingConfirm?.variant || 'danger'}
        pending={actionMut.isPending}
        onCancel={() => setPendingConfirm(null)}
        onConfirm={() => {
          if (!pendingConfirm) return;
          const run = pendingConfirm.run;
          actionMut.mutate(async () => {
            try {
              return await run();
            } finally {
              setPendingConfirm(null);
            }
          });
        }}
      />

      <Modal isOpen={!!newKeySecret} onClose={() => setNewKeySecret(null)} title="API Key Secret" description="Shown once." maxWidth="lg">
        <div className="space-y-3">
          <div className="p-2.5 rounded-lg border status-warning flex items-start gap-2 text-xs">
            <AlertTriangle className="w-4 h-4 shrink-0 text-status-warning mt-0.5" aria-hidden="true" />
            <div className="text-xs">Only the SHA-256 hash is stored.{newKeyGraceUntil && ` Grace until ${new Date(newKeyGraceUntil).toLocaleString()}.`}</div>
          </div>
          {newKeySecret && (
            <>
              <CodeBlock code={newKeySecret} language="api-key" />
              <div className="space-y-2 pt-1 border-t border-border-subtle">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-brand-muted">Quickstart snippet</span>
                  <div className="inline-flex rounded-lg border border-border-subtle bg-surface-elevated p-0.5 text-xs">
                    {QUICKSTART_TABS.map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setSnippetLang(id)}
                        className={`px-2 py-0.5 rounded font-medium ${
                          snippetLang === id
                            ? 'bg-accent-primary text-accent-contrast'
                            : 'text-brand-muted hover:text-brand-title'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <CodeBlock
                  code={buildKeyQuickstart(
                    snippetLang,
                    typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080',
                    newKeySecret
                  )}
                  language={snippetLang === 'ts' ? 'typescript' : snippetLang === 'env' ? 'dotenv' : snippetLang}
                />
              </div>
            </>
          )}
          <div className="flex items-center justify-between">
            <button type="button" onClick={() => { setNewKeySecret(null); onNavigateToPlayground(); }} className="flex items-center gap-1 text-xs text-accent-primary"><Zap className="w-3.5 h-3.5" aria-hidden="true" />Playground ↗</button>
            <button type="button" onClick={() => setNewKeySecret(null)} className={BTN_PRIMARY}>Done</button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
