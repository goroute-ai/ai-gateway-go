import React, { useState, useEffect } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { adminApi } from '../api/admin';
import { useAuth } from '../context/AuthContext';
import { usePermissions } from '../hooks/usePermissions';
import { useUrlParam } from '../hooks/useUrlState';
import { BTN_PRIMARY, BTN_ELEV } from '../components/common/Modal';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { TabList, tabPanelProps } from '../components/common/TabList';
import { ErrorAlert } from '../components/common/ErrorAlert';
import type { A2AAgent, MCPServer, MCPSpecInfo, MCPRuntimeSpecState } from '../types';
import { Activity, Bot, Layers, Plus, RefreshCw, Search } from 'lucide-react';
import { McpTab } from './agentic/MCPTab';
import { McpServerModals } from './agentic/MCPServerModals';
import { McpToolsetCredModals } from './agentic/MCPToolsetCredModals';
import { A2aTab } from './agentic/A2ATab';
import { A2aModals } from './agentic/A2AModals';

const AGENTIC_TABS = ['mcp', 'a2a'] as const;

export const AgenticView: React.FC = () => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { isPlatformAdmin, canWriteOrg } = usePermissions();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useUrlParam<'mcp' | 'a2a'>('tab', 'mcp', AGENTIC_TABS);
  const [searchFilter, setSearchFilter] = useUrlParam('q', '');

  const [showServerModal, setShowServerModal] = useState(false);
  const [editingServer, setEditingServer] = useState<MCPServer | null>(null);
  const [showToolsetModal, setShowToolsetModal] = useState(false);
  const [showCredModal, setShowCredModal] = useState(false);
  const [credServerId, setCredServerId] = useState('');
  const [showAgentModal, setShowAgentModal] = useState(false);
  const [showPushModal, setShowPushModal] = useState(false);
  const [syncingServerId, setSyncingServerId] = useState<string | null>(null);
  const [togglingAgentId, setTogglingAgentId] = useState<string | null>(null);
  const [killSwitchTarget, setKillSwitchTarget] = useState<{ agent: A2AAgent; killed: boolean } | null>(null);

  const [gatewaySpecVersion, setGatewaySpecVersion] = useState('2026-07-28');
  const [gatewayStrictSchema, setGatewayStrictSchema] = useState(false);

  const { data: mcpSpecData, isLoading: isSpecLoading } = useQuery<MCPRuntimeSpecState>({
    queryKey: ['admin', 'mcp-spec', sessionVersion],
    queryFn: () => adminApi.getMCPSpec(adminKey),
    enabled: isUnlocked && isPlatformAdmin,
  });

  useEffect(() => {
    if (mcpSpecData?.active_protocol_version) {
      setGatewaySpecVersion(mcpSpecData.active_protocol_version);
      setGatewayStrictSchema(Boolean(mcpSpecData.strict_schema_validation));
    }
  }, [mcpSpecData?.active_protocol_version, mcpSpecData?.strict_schema_validation]);

  const updateSpecMutation = useMutation({
    mutationFn: (payload: { protocol_version: string; strict_schema_validation?: boolean }) =>
      adminApi.updateMCPSpec(adminKey, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-spec'] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'config'] });
    },
  });

  const updateServerMutation = useMutation({
    mutationFn: ({
      serverId,
      payload,
    }: {
      serverId: string;
      payload: Parameters<typeof adminApi.updateMCPServer>[2];
    }) => adminApi.updateMCPServer(adminKey, serverId, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-servers'] });
      setEditingServer(null);
    },
  });

  const {
    data: mcpServersData,
    isLoading: isMCPLoading,
    isError: isMCPError,
    error: mcpError,
    refetch: refetchMCP,
  } = useQuery({
    queryKey: ['admin', 'mcp-servers', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listMCPServers(adminKey, activeOrgId),
    enabled: isUnlocked,
  });

  const {
    data: mcpToolsetsData,
    isError: isToolsetsError,
    error: toolsetsError,
    refetch: refetchToolsets,
  } = useQuery({
    queryKey: ['admin', 'mcp-toolsets', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listMCPToolsets(adminKey, activeOrgId),
    enabled: isUnlocked && activeTab === 'mcp',
  });

  const {
    data: mcpToolsData,
    isLoading: isToolsLoading,
    isError: isToolsError,
    error: toolsError,
    refetch: refetchTools,
  } = useQuery({
    queryKey: ['admin', 'mcp-tools', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listMCPTools(adminKey, activeOrgId),
    enabled: isUnlocked && activeTab === 'mcp',
  });

  const {
    data: a2aAgentsData,
    isLoading: isA2ALoading,
    isError: isA2AError,
    error: a2aError,
    refetch: refetchA2A,
  } = useQuery({
    queryKey: ['admin', 'a2a-agents', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listA2AAgents(adminKey, activeOrgId),
    enabled: isUnlocked,
  });

  const createServerMutation = useMutation({
    mutationFn: (payload: Parameters<typeof adminApi.createMCPServer>[1]) =>
      adminApi.createMCPServer(adminKey, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-servers'] });
      setShowServerModal(false);
    },
  });

  const createToolsetMutation = useMutation({
    mutationFn: (payload: Parameters<typeof adminApi.createMCPToolset>[1]) =>
      adminApi.createMCPToolset(adminKey, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-toolsets'] });
      setShowToolsetModal(false);
    },
  });

  const createAgentMutation = useMutation({
    mutationFn: (payload: Parameters<typeof adminApi.createA2AAgent>[1]) =>
      adminApi.createA2AAgent(adminKey, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'a2a-agents'] });
      setShowAgentModal(false);
    },
  });

  const syncServerMutation = useMutation({
    mutationFn: (serverId: string) => {
      setSyncingServerId(serverId);
      return adminApi.syncMCPServer(adminKey, serverId);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-servers'] });
      queryClient.invalidateQueries({ queryKey: ['admin', 'mcp-tools'] });
    },
    onSettled: () => setSyncingServerId(null),
  });

  const killSwitchMutation = useMutation({
    mutationFn: ({ agentId, killed, reason }: { agentId: string; killed: boolean; reason?: string }) => {
      setTogglingAgentId(agentId);
      return adminApi.setA2AKillSwitch(adminKey, agentId, killed, reason);
    },
    onSuccess: () => {
      setKillSwitchTarget(null);
      queryClient.invalidateQueries({ queryKey: ['admin', 'a2a-agents'] });
    },
    onSettled: () => setTogglingAgentId(null),
  });

  const setUserCredMutation = useMutation({
    mutationFn: (payload: Parameters<typeof adminApi.setMCPUserCredential>[1]) =>
      adminApi.setMCPUserCredential(adminKey, payload),
    onSuccess: () => {
      setShowCredModal(false);
      setCredServerId('');
    },
  });

  const setPushConfigMutation = useMutation({
    mutationFn: (payload: Parameters<typeof adminApi.setA2APushConfig>[1]) =>
      adminApi.setA2APushConfig(adminKey, payload),
    onSuccess: () => {
      setShowPushModal(false);
    },
  });

  const mcpServers = mcpServersData?.servers || mcpServersData?.data || [];
  const mcpToolsets = mcpToolsetsData?.toolsets || mcpToolsetsData?.data || [];
  const mcpTools = mcpToolsData?.tools || [];
  const a2aAgents = a2aAgentsData?.agents || a2aAgentsData?.data || [];
  const availableSpecs: MCPSpecInfo[] = mcpSpecData?.available_specs || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-brand-title flex items-center gap-2">
            <Bot className="w-5 h-5 text-accent-primary" aria-hidden="true" />
            Agentic Ecosystem (MCP &amp; A2A)
          </h1>
          <p className="text-xs text-brand-muted mt-1">
            Standard Model Context Protocol tool runtime orchestration and Agent-to-Agent mesh with instant emergency kill-switches.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {canWriteOrg &&
            (activeTab === 'mcp' ? (
              <React.Fragment key="mcp-actions">
                <button
                  type="button"
                  onClick={() => {
                    setCredServerId('');
                    setShowCredModal(true);
                  }}
                  className={BTN_ELEV}
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  Set User BYOK
                </button>
                <button type="button" onClick={() => setShowToolsetModal(true)} className={BTN_ELEV}>
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  Create Toolset
                </button>
                <button type="button" onClick={() => setShowServerModal(true)} className={BTN_PRIMARY}>
                  <span className="flex items-center gap-1.5">
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Register MCP Server
                  </span>
                </button>
              </React.Fragment>
            ) : (
              <React.Fragment key="a2a-actions">
                <button type="button" onClick={() => setShowPushModal(true)} className={BTN_ELEV}>
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  Push Webhook
                </button>
                <button type="button" onClick={() => setShowAgentModal(true)} className={BTN_PRIMARY}>
                  <span className="flex items-center gap-1.5">
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Register A2A Agent
                  </span>
                </button>
              </React.Fragment>
            ))}
          <button
            type="button"
            onClick={() => {
              if (activeTab === 'mcp') {
                refetchMCP();
                refetchToolsets();
                refetchTools();
              } else {
                refetchA2A();
              }
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-surface-base border border-border-subtle hover:border-border-strong text-brand-body hover:text-brand-title rounded text-xs transition"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {isMCPError && (
        <ErrorAlert error={mcpError} title="Failed to load MCP servers" onRetry={() => refetchMCP()} />
      )}
      {isToolsetsError && (
        <ErrorAlert
          error={toolsetsError}
          title="Failed to load MCP toolsets"
          onRetry={() => refetchToolsets()}
        />
      )}
      {isToolsError && (
        <ErrorAlert error={toolsError} title="Failed to load MCP tools" onRetry={() => refetchTools()} />
      )}
      {isA2AError && (
        <ErrorAlert error={a2aError} title="Failed to load A2A agents" onRetry={() => refetchA2A()} />
      )}
      {syncServerMutation.isError && (
        <ErrorAlert error={syncServerMutation.error} title="Failed to sync MCP server" />
      )}
      {killSwitchMutation.isError && (
        <ErrorAlert error={killSwitchMutation.error} title="Failed to toggle A2A kill-switch" />
      )}

      <div className="border-b border-border-subtle">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabList
            idPrefix="agentic"
            ariaLabel="Agentic protocol sections"
            activeTab={activeTab}
            onChange={setActiveTab}
            tabs={[
              {
                id: 'mcp',
                icon: <Layers className="w-4 h-4" aria-hidden="true" />,
                label: `Model Context Protocol (${mcpServers.length} Servers, ${mcpTools.length} Tools)`,
              },
              {
                id: 'a2a',
                icon: <Activity className="w-4 h-4" aria-hidden="true" />,
                label: `A2A Mesh Protocol (${a2aAgents.length} Agents)`,
              },
            ]}
          />

          <div className="flex items-center gap-2 pb-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-brand-muted absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                id="agentic-search-filter"
                name="agenticSearch"
                type="text"
                aria-label="Search agentic tools or agents"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder={activeTab === 'mcp' ? 'Search tools...' : 'Search agents...'}
                className="pl-8 pr-3 py-1 text-xs bg-surface-input border border-border-subtle rounded text-brand-body placeholder-brand-muted focus:border-accent-primary font-mono w-56"
              />
            </div>
          </div>
        </div>
      </div>

      {activeTab === 'mcp' && (
        <div {...tabPanelProps('agentic', 'mcp')}>
        <McpTab
          isPlatformAdmin={isPlatformAdmin}
          canWriteOrg={canWriteOrg}
          mcpSpecData={mcpSpecData}
          isSpecLoading={isSpecLoading}
          gatewaySpecVersion={gatewaySpecVersion}
          gatewayStrictSchema={gatewayStrictSchema}
          onGatewaySpecVersionChange={setGatewaySpecVersion}
          onGatewayStrictSchemaChange={setGatewayStrictSchema}
          onApplySpec={() =>
            updateSpecMutation.mutate({
              protocol_version: gatewaySpecVersion,
              strict_schema_validation: gatewayStrictSchema,
            })
          }
          isApplyingSpec={updateSpecMutation.isPending}
          applySpecError={updateSpecMutation.isError ? updateSpecMutation.error : null}
          mcpServers={mcpServers}
          isMCPLoading={isMCPLoading}
          mcpToolsets={mcpToolsets}
          mcpTools={mcpTools}
          isToolsLoading={isToolsLoading}
          searchFilter={searchFilter}
          onEditServer={setEditingServer}
          onSetByok={(serverId) => {
            setCredServerId(serverId);
            setShowCredModal(true);
          }}
          onSyncServer={(serverId) => syncServerMutation.mutate(serverId)}
          syncingServerId={syncingServerId}
        />
        </div>
      )}

      {activeTab === 'a2a' && (
        <div {...tabPanelProps('agentic', 'a2a')}>
        <A2aTab
          agents={a2aAgents}
          isLoading={isA2ALoading}
          searchFilter={searchFilter}
          canWriteOrg={canWriteOrg}
          togglingAgentId={togglingAgentId}
          onToggleKillSwitch={(agent, killed) => setKillSwitchTarget({ agent, killed })}
        />
        </div>
      )}

      <McpServerModals
        activeOrgId={activeOrgId}
        availableSpecs={availableSpecs}
        showServerModal={showServerModal}
        onCloseServerModal={() => setShowServerModal(false)}
        onCreateServer={(payload) => createServerMutation.mutate(payload)}
        isCreatingServer={createServerMutation.isPending}
        createServerError={createServerMutation.isError ? createServerMutation.error : null}
        editingServer={editingServer}
        onCloseEditServer={() => setEditingServer(null)}
        onUpdateServer={(payload) => updateServerMutation.mutate(payload)}
        isUpdatingServer={updateServerMutation.isPending}
        updateServerError={updateServerMutation.isError ? updateServerMutation.error : null}
      />

      <McpToolsetCredModals
        activeOrgId={activeOrgId}
        mcpServers={mcpServers}
        mcpTools={mcpTools}
        showToolsetModal={showToolsetModal}
        onCloseToolsetModal={() => setShowToolsetModal(false)}
        onCreateToolset={(payload) => createToolsetMutation.mutate(payload)}
        isCreatingToolset={createToolsetMutation.isPending}
        createToolsetError={createToolsetMutation.isError ? createToolsetMutation.error : null}
        showCredModal={showCredModal}
        initialCredServerId={credServerId}
        onCloseCredModal={() => setShowCredModal(false)}
        onSaveUserCred={(payload) => setUserCredMutation.mutate(payload)}
        isSavingUserCred={setUserCredMutation.isPending}
        saveUserCredError={setUserCredMutation.isError ? setUserCredMutation.error : null}
      />

      <A2aModals
        activeOrgId={activeOrgId}
        showAgentModal={showAgentModal}
        onCloseAgentModal={() => setShowAgentModal(false)}
        onCreateAgent={(payload) => createAgentMutation.mutate(payload)}
        isCreatingAgent={createAgentMutation.isPending}
        createAgentError={createAgentMutation.isError ? createAgentMutation.error : null}
        showPushModal={showPushModal}
        onClosePushModal={() => setShowPushModal(false)}
        onSavePushConfig={(payload) => setPushConfigMutation.mutate(payload)}
        isSavingPushConfig={setPushConfigMutation.isPending}
        savePushConfigError={setPushConfigMutation.isError ? setPushConfigMutation.error : null}
      />

      <ConfirmDialog
        open={!!killSwitchTarget}
        title={killSwitchTarget?.killed ? 'Activate A2A Emergency Kill-Switch' : 'Revive A2A Agent'}
        description={
          killSwitchTarget?.killed
            ? `Immediately block all A2A task routing to "${killSwitchTarget.agent.name}" (${killSwitchTarget.agent.slug})?`
            : `Re-enable A2A task routing to "${killSwitchTarget?.agent.name || ''}" (${killSwitchTarget?.agent.slug || ''})?`
        }
        confirmLabel={killSwitchTarget?.killed ? 'Kill Agent' : 'Revive Agent'}
        busyLabel="Updating..."
        variant={killSwitchTarget?.killed ? 'danger' : 'warning'}
        pending={killSwitchMutation.isPending}
        reasonLabel="Audit Reason (optional)"
        reasonPlaceholder="e.g. runaway loop detected during incident #412"
        onCancel={() => setKillSwitchTarget(null)}
        onConfirm={(reason) => {
          if (!killSwitchTarget) return;
          killSwitchMutation.mutate({
            agentId: killSwitchTarget.agent.id,
            killed: killSwitchTarget.killed,
            reason,
          });
        }}
      />
    </div>
  );
};
