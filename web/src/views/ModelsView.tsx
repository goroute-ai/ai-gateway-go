import React, { useState, useMemo, Suspense, lazy } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { useUrlParam } from '../hooks/useUrlState';
import { BTN_ACC } from '../components/common/Modal';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { TabList, tabPanelProps } from '../components/common/TabList';
import { ErrorAlert, isPlatformAdminForbidden } from '../components/common/ErrorAlert';
import type { GlobalModel, ModelGroup, Deployment } from '../types';
import { Clock, Layers, Plus, RefreshCw } from 'lucide-react';
import { CatalogueExplorerTab } from './models/CatalogueExplorerTab';
import { GroupsDeploymentsTab } from './models/GroupsDeploymentsTab';
import { PricingModals } from './models/PricingModals';
import { GroupFormModal } from './models/GroupFormModal';
import { DeploymentFormModal } from './models/DeploymentFormModal';

const CatalogueTab = lazy(() => import('./models/CatalogueTab'));

const MODELS_TABS = ['catalogue', 'groups', 'custom'] as const;

export const ModelsView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { isPlatformAdmin, canManageCatalogue, canWriteOrg } = usePermissions();
  const queryClient = useQueryClient();

  const [activeTab, setActiveTab] = useUrlParam<'catalogue' | 'groups' | 'custom'>('tab', 'catalogue', MODELS_TABS);
  const [searchQuery, setSearchQuery] = useUrlParam('q', '');
  const [providerFilter, setProviderFilter] = useUrlParam('provider', '');

  const [selectedModel, setSelectedModel] = useState<GlobalModel | null>(null);
  const [historyModel, setHistoryModel] = useState<GlobalModel | null>(null);

  const [showCreateGroupModal, setShowCreateGroupModal] = useState(false);
  const [editingGroup, setEditingGroup] = useState<ModelGroup | null>(null);

  const [deployGroupId, setDeployGroupId] = useState<string | null>(null);
  const [editingDeploy, setEditingDeploy] = useState<Deployment | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    variant: 'danger' | 'warning';
    run: () => void;
  } | null>(null);

  const {
    data: catalogueData,
    isLoading: isCatLoading,
    isError: isCatError,
    error: catError,
    refetch: refetchCat,
  } = useQuery({
    queryKey: ['admin', 'catalogue', sessionVersion],
    queryFn: () => adminApi.listCatalogue(adminKey),
    enabled: isUnlocked,
    retry: (count, err) => !isPlatformAdminForbidden(err) && count < 2,
  });

  const {
    data: groupsData,
    isLoading: isGroupsLoading,
    isError: isGroupsError,
    error: groupsError,
    refetch: refetchGroups,
  } = useQuery({
    queryKey: ['admin', 'model-groups', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listModelGroups(adminKey, activeOrgId),
    enabled: isUnlocked,
  });

  const visibleGroupIds = useMemo(
    () => (groupsData?.data || []).map((g) => g.id).sort(),
    [groupsData?.data]
  );

  const {
    data: deploymentsData,
    isError: isDepsError,
    error: depsError,
    refetch: refetchDeps,
  } = useQuery({
    queryKey: [
      'admin',
      'deployments',
      sessionVersion,
      isPlatformAdmin ? 'all' : visibleGroupIds.join(','),
    ],
    queryFn: async () => {
      if (isPlatformAdmin) {
        return adminApi.listDeployments(adminKey);
      }
      if (visibleGroupIds.length === 0) {
        return { data: [] as Deployment[] };
      }
      const perGroup = await Promise.all(
        visibleGroupIds.map((gid) => adminApi.listDeployments(adminKey, gid))
      );
      return { data: perGroup.flatMap((res) => res.data || []) };
    },
    enabled: isUnlocked && (isPlatformAdmin || groupsData !== undefined),
  });

  const { data: credsData } = useQuery({
    queryKey: ['admin', 'credentials', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listCredentials(adminKey, activeOrgId),
    enabled: isUnlocked && !!activeOrgId,
  });

  const syncMutation = useMutation({
    mutationFn: () => adminApi.syncDiscovery(adminKey),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue', sessionVersion] });
    },
  });

  const importMutation = useMutation({
    mutationFn: (prov?: string) => adminApi.importCatalogue(adminKey, prov),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue', sessionVersion] });
    },
  });

  const pricingMutation = useMutation({
    mutationFn: (data: any) => adminApi.updatePricing(adminKey, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'catalogue', sessionVersion] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'pricing-history', sessionVersion] });
      setSelectedModel(null);
    },
  });

  const closeGroupModal = () => {
    setShowCreateGroupModal(false);
    setEditingGroup(null);
  };

  const closeDeployModal = () => {
    setDeployGroupId(null);
    setEditingDeploy(null);
  };

  const saveGroupMutation = useMutation({
    mutationFn: ({ id, data }: { id?: string | null; data: Partial<ModelGroup> }) =>
      id ? adminApi.updateModelGroup(adminKey, id, data) : adminApi.createModelGroup(adminKey, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'model-groups', sessionVersion] });
      closeGroupModal();
    },
  });

  const deleteGroupMutation = useMutation({
    mutationFn: (id: string) => adminApi.deleteModelGroup(adminKey, id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'model-groups', sessionVersion] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'deployments', sessionVersion] });
    },
  });

  const createDeploymentMutation = useMutation({
    mutationFn: (data: Partial<Deployment>) => adminApi.createDeployment(adminKey, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'deployments', sessionVersion] });
      closeDeployModal();
    },
  });

  const patchDeploymentMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<Deployment> }) =>
      adminApi.patchDeployment(adminKey, id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'deployments', sessionVersion] });
      closeDeployModal();
    },
  });

  const deleteDeploymentMutation = useMutation({
    mutationFn: (id: string) => adminApi.deleteDeployment(adminKey, id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'deployments', sessionVersion] });
    },
  });

  const { data: healthData } = useQuery({
    queryKey: ['admin', 'deployment-health', sessionVersion],
    queryFn: () => adminApi.listDeploymentHealth(adminKey),
    enabled: isUnlocked && isPlatformAdmin && activeTab === 'groups',
    staleTime: 15000,
  });

  const healthByDeploymentId = useMemo(() => {
    const map: Record<string, { status: string; latencyMs: number }> = {};
    for (const h of healthData?.data || []) {
      map[h.deployment_id] = { status: h.status, latencyMs: h.probe_latency_ms };
    }
    return map;
  }, [healthData]);

  const deploymentsByGroup = useMemo(() => {
    const map = new Map<string, Deployment[]>();
    if (!deploymentsData?.data) return map;
    for (const d of deploymentsData.data) {
      const list = map.get(d.model_group_id) || [];
      list.push(d);
      map.set(d.model_group_id, list);
    }
    return map;
  }, [deploymentsData]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-brand-title tracking-tight flex items-center gap-2">
            Model Catalogue &amp; Routing Topologies
          </h1>
          <p className="text-xs text-brand-muted mt-1">
            {activeTab === 'groups'
              ? `Org-scoped routing aliases and deployments for ${activeOrgId}.`
              : 'Cluster-wide curated model catalogue, capabilities, and micro-dollar pricing.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {activeTab === 'catalogue' &&
            canManageCatalogue && (
              <>
                <button
                  type="button"
                  onClick={() => importMutation.mutate(undefined)}
                  disabled={importMutation.isPending}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border-subtle hover:border-border-strong bg-surface-elevated text-xs font-medium text-brand-body hover:text-brand-title transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${importMutation.isPending ? 'animate-spin' : ''}`} aria-hidden="true" />
                  <span>Import All Models</span>
                </button>
                <button
                  type="button"
                  onClick={() => syncMutation.mutate()}
                  disabled={syncMutation.isPending}
                  className={BTN_ACC}
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncMutation.isPending ? 'animate-spin' : ''}`} aria-hidden="true" />
                  <span>Sync Discovery</span>
                </button>
              </>
            )}
          {activeTab === 'groups' &&
            canWriteOrg && (
              <button
                type="button"
                onClick={() => {
                  setEditingGroup(null);
                  setShowCreateGroupModal(true);
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent-primary hover:bg-accent-dark text-xs font-semibold text-accent-contrast transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>New Model Group</span>
              </button>
            )}
        </div>
      </div>

      <div className="border-b border-border-subtle">
        <TabList
          idPrefix="models"
          ariaLabel="Model catalogue sections"
          activeTab={activeTab}
          onChange={setActiveTab}
          tabs={[
            {
              id: 'catalogue',
              icon: <Layers className="w-3.5 h-3.5" aria-hidden="true" />,
              label: `Curated Catalogue (${catalogueData?.data?.length ?? 0})`,
            },
            {
              id: 'groups',
              icon: <Layers className="w-3.5 h-3.5" aria-hidden="true" />,
              label: `Routing Topologies & Groups (${groupsData?.data?.length ?? 0})`,
            },
            {
              id: 'custom',
              icon: <Clock className="w-3.5 h-3.5" aria-hidden="true" />,
              label: 'Custom & Stale',
            },
          ]}
        />
      </div>

      {activeTab === 'custom' && (
        <div {...tabPanelProps('models', 'custom')}>
          <Suspense
            fallback={
              <div className="p-4 text-xs text-brand-muted font-mono">
                Loading custom catalogue manager...
              </div>
            }
          >
            <CatalogueTab models={catalogueData?.data || []} />
          </Suspense>
        </div>
      )}

      {isCatError && !isPlatformAdminForbidden(catError) && (
        <ErrorAlert error={catError} title="Failed to load global model catalogue" onRetry={() => refetchCat()} />
      )}
      {syncMutation.isError && <ErrorAlert error={syncMutation.error} title="Discovery sync failed" />}
      {importMutation.isError && <ErrorAlert error={importMutation.error} title="Catalogue import failed" />}
      {pricingMutation.isError && !selectedModel && (
        <ErrorAlert error={pricingMutation.error} title="Failed to update pricing" />
      )}
      {saveGroupMutation.isError && !showCreateGroupModal && (
        <ErrorAlert error={saveGroupMutation.error} title="Failed to save model group" />
      )}
      {deleteGroupMutation.isError && (
        <ErrorAlert error={deleteGroupMutation.error} title="Failed to delete model group" />
      )}
      {patchDeploymentMutation.isError && !deployGroupId && (
        <ErrorAlert error={patchDeploymentMutation.error} title="Failed to update deployment" />
      )}
      {deleteDeploymentMutation.isError && (
        <ErrorAlert error={deleteDeploymentMutation.error} title="Failed to delete deployment" />
      )}
      {isGroupsError && (
        <ErrorAlert error={groupsError} title="Failed to load model groups" onRetry={() => refetchGroups()} />
      )}
      {isDepsError && (
        <ErrorAlert error={depsError} title="Failed to load deployments" onRetry={() => refetchDeps()} />
      )}

      {activeTab === 'catalogue' && (
        <div {...tabPanelProps('models', 'catalogue')}>
          <CatalogueExplorerTab
            models={catalogueData?.data || []}
            isLoading={isCatLoading}
            isError={isCatError}
            error={catError}
            searchQuery={searchQuery}
            providerFilter={providerFilter}
            canManageCatalogue={canManageCatalogue}
            onSearchChange={setSearchQuery}
            onProviderFilterChange={setProviderFilter}
            onViewHistory={setHistoryModel}
            onEditPricing={setSelectedModel}
          />
        </div>
      )}

      {activeTab === 'groups' && (
        <div {...tabPanelProps('models', 'groups')}>
          <GroupsDeploymentsTab
          groups={groupsData?.data || []}
          isLoading={isGroupsLoading}
          deploymentsByGroup={deploymentsByGroup}
          healthByDeploymentId={healthByDeploymentId}
          canWriteOrg={canWriteOrg}
          onEditGroup={(g) => {
            setEditingGroup(g);
            setShowCreateGroupModal(true);
          }}
          onDeleteGroup={(id) => {
            const grp = (groupsData?.data || []).find((x) => x.id === id);
            setConfirmAction({
              title: 'Delete Model Group',
              description: `Delete model group "${grp?.alias || id}" and its routing alias?`,
              confirmLabel: 'Delete Group',
              variant: 'danger',
              run: () => deleteGroupMutation.mutate(id),
            });
          }}
          onAddDeployment={(gid) => {
            setEditingDeploy(null);
            setDeployGroupId(gid);
          }}
          onToggleDeploymentStatus={(d) => {
            if (d.status !== 'disabled') {
              setConfirmAction({
                title: 'Drain Deployment',
                description: `Drain deployment "${d.deployment_name || d.global_model_id || d.id}"? New traffic will stop routing to this deployment.`,
                confirmLabel: 'Drain Deployment',
                variant: 'warning',
                run: () => patchDeploymentMutation.mutate({ id: d.id, data: { status: 'disabled' } }),
              });
            } else {
              patchDeploymentMutation.mutate({ id: d.id, data: { status: 'active' } });
            }
          }}
          onEditDeployment={(d) => {
            setEditingDeploy(d);
            setDeployGroupId(d.model_group_id);
          }}
          onDeleteDeployment={(id) => {
            const dep = (deploymentsData?.data || []).find((x) => x.id === id);
            setConfirmAction({
              title: 'Delete Deployment',
              description: `Delete deployment "${dep?.deployment_name || dep?.global_model_id || id}"?`,
              confirmLabel: 'Delete Deployment',
              variant: 'danger',
              run: () => deleteDeploymentMutation.mutate(id),
            });
          }}
          />
        </div>
      )}

      <PricingModals
        adminKey={adminKey}
        isUnlocked={isUnlocked}
        sessionVersion={sessionVersion}
        selectedModel={selectedModel}
        historyModel={historyModel}
        isSavingPricing={pricingMutation.isPending}
        pricingError={pricingMutation.isError ? pricingMutation.error : null}
        onClosePricing={() => setSelectedModel(null)}
        onCloseHistory={() => setHistoryModel(null)}
        onSavePricing={(payload) => pricingMutation.mutate(payload)}
      />

      {showCreateGroupModal && (
        <GroupFormModal
          key={editingGroup ? `${editingGroup.id}:${editingGroup.updated_at || ''}` : 'new-group'}
          open={showCreateGroupModal}
          editingGroup={editingGroup}
          activeOrgId={activeOrgId}
          isPending={saveGroupMutation.isPending}
          error={saveGroupMutation.isError ? saveGroupMutation.error : null}
          onClose={closeGroupModal}
          onSave={(payload) => saveGroupMutation.mutate(payload)}
        />
      )}

      {deployGroupId && (
        <DeploymentFormModal
          key={
            editingDeploy
              ? `${deployGroupId}:${editingDeploy.id}:${editingDeploy.status}:${editingDeploy.updated_at || ''}`
              : `${deployGroupId}:new-deployment`
          }
          deployGroupId={deployGroupId}
          editingDeploy={editingDeploy}
          catalogueModels={catalogueData?.data || []}
          credentials={credsData?.data || []}
          isPending={createDeploymentMutation.isPending || patchDeploymentMutation.isPending}
          error={
            createDeploymentMutation.isError || patchDeploymentMutation.isError
              ? createDeploymentMutation.error || patchDeploymentMutation.error
              : null
          }
          onClose={closeDeployModal}
          onCreate={(data) => createDeploymentMutation.mutate(data)}
          onPatch={(payload) => patchDeploymentMutation.mutate(payload)}
        />
      )}

      <ConfirmDialog
        open={!!confirmAction}
        title={confirmAction?.title || ''}
        description={confirmAction?.description || ''}
        confirmLabel={confirmAction?.confirmLabel || 'Confirm'}
        variant={confirmAction?.variant || 'danger'}
        pending={deleteGroupMutation.isPending || deleteDeploymentMutation.isPending || patchDeploymentMutation.isPending}
        onCancel={() => setConfirmAction(null)}
        onConfirm={() => {
          if (confirmAction) confirmAction.run();
          setConfirmAction(null);
        }}
      />
    </div>
  );
};
