import React, { useMemo, useState } from 'react';
import { Badge } from '../../components/common/Badge';
import { CodeBlock } from '../../components/common/CodeBlock';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { BTN_PRIMARY, CARD_CLS, EMPTY_CLS, Modal } from '../../components/common/Modal';
import type {
  MCPRuntimeSpecState,
  MCPServer,
  MCPSpecInfo,
  MCPTool,
  MCPToolset,
} from '../../types';
import { Layers, Plus, RefreshCw, Settings, Zap } from 'lucide-react';

interface McpTabProps {
  isPlatformAdmin: boolean;
  canWriteOrg: boolean;
  mcpSpecData?: MCPRuntimeSpecState;
  isSpecLoading: boolean;
  gatewaySpecVersion: string;
  gatewayStrictSchema: boolean;
  onGatewaySpecVersionChange: (ver: string) => void;
  onGatewayStrictSchemaChange: (strict: boolean) => void;
  onApplySpec: () => void;
  isApplyingSpec: boolean;
  applySpecError: unknown;
  mcpServers: MCPServer[];
  isMCPLoading: boolean;
  mcpToolsets: MCPToolset[];
  mcpTools: MCPTool[];
  isToolsLoading: boolean;
  searchFilter: string;
  onEditServer: (srv: MCPServer) => void;
  onSetByok: (serverId: string) => void;
  onSyncServer: (serverId: string) => void;
  syncingServerId: string | null;
}

export const McpTab: React.FC<McpTabProps> = ({
  isPlatformAdmin,
  canWriteOrg,
  mcpSpecData,
  isSpecLoading,
  gatewaySpecVersion,
  gatewayStrictSchema,
  onGatewaySpecVersionChange,
  onGatewayStrictSchemaChange,
  onApplySpec,
  isApplyingSpec,
  applySpecError,
  mcpServers,
  isMCPLoading,
  mcpToolsets,
  mcpTools,
  isToolsLoading,
  searchFilter,
  onEditServer,
  onSetByok,
  onSyncServer,
  syncingServerId,
}) => {
  const [selectedTool, setSelectedTool] = useState<MCPTool | null>(null);

  const availableSpecs: MCPSpecInfo[] = mcpSpecData?.available_specs || [];
  const selectedSpecMeta = availableSpecs.find((s) => s.version === gatewaySpecVersion);

  const toolCountByServer = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of mcpTools) {
      counts.set(t.server_id, (counts.get(t.server_id) || 0) + 1);
    }
    return counts;
  }, [mcpTools]);

  const filteredTools = mcpTools.filter((t) => {
    if (!searchFilter.trim()) return true;
    const term = searchFilter.toLowerCase();
    return (
      t.name?.toLowerCase().includes(term) || t.description?.toLowerCase().includes(term)
    );
  });

  return (
    <div className="space-y-6">
      {isPlatformAdmin && (
        <div className={`${CARD_CLS} p-4 space-y-3`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <Zap className="w-4 h-4 text-accent-primary" aria-hidden="true" />
                <h2 className="text-xs font-mono uppercase tracking-wider text-brand-title font-semibold">
                  Gateway MCP Specification
                </h2>
                <Badge variant="info">
                  Active: {mcpSpecData?.active_protocol_version || gatewaySpecVersion}
                </Badge>
                {selectedSpecMeta && (
                  <span className="text-xs font-mono text-brand-muted">
                    {selectedSpecMeta.schema_def_count} defs · {selectedSpecMeta.transport_mode} ·{' '}
                    {[
                      selectedSpecMeta.supports_sessions ? 'Sessions' : 'Stateless',
                      selectedSpecMeta.supports_batching && 'Batch',
                      selectedSpecMeta.supports_server_discover ? 'discover' : 'init',
                      selectedSpecMeta.supports_tasks && 'Tasks',
                      selectedSpecMeta.requires_protocol_version_header && 'ProtoHdr',
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </span>
                )}
              </div>
              <p className="text-xs text-brand-muted mt-1">
                {selectedSpecMeta?.summary || 'Select active MCP schema release.'}
              </p>
            </div>

            <div className="flex items-center gap-3">
              <label
                htmlFor="mcp-gateway-strict-schema"
                className="flex items-center gap-1.5 text-xs font-mono text-brand-body cursor-pointer"
              >
                <input
                  id="mcp-gateway-strict-schema"
                  name="mcpGatewayStrictSchema"
                  type="checkbox"
                  checked={gatewayStrictSchema}
                  onChange={(e) => onGatewayStrictSchemaChange(e.target.checked)}
                />
                Strict schema.yaml
              </label>
              <button
                type="button"
                disabled={isApplyingSpec || isSpecLoading}
                onClick={onApplySpec}
                className={BTN_PRIMARY}
              >
                {isApplyingSpec ? 'Applying...' : 'Apply Spec'}
              </button>
            </div>
          </div>

          {Boolean(applySpecError) && (
            <ErrorAlert error={applySpecError} title="Failed to switch MCP spec" />
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-2">
            {availableSpecs.map((specItem) => {
              const isSelected = specItem.version === gatewaySpecVersion;
              const isLive = specItem.version === mcpSpecData?.active_protocol_version;
              return (
                <button
                  key={specItem.version}
                  type="button"
                  onClick={() => onGatewaySpecVersionChange(specItem.version)}
                  className={`text-left p-2.5 rounded-lg border font-mono ${
                    isSelected
                      ? 'border-accent-primary bg-accent-primary/10 text-brand-title'
                      : 'border-border-subtle bg-surface-elevated/40 text-brand-muted hover:text-brand-body'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-xs font-bold">{specItem.version}</span>
                    {isLive && <Badge variant="success">Live</Badge>}
                  </div>
                  <div className="text-xs mt-1 truncate" title={specItem.label}>
                    {specItem.transport_mode}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      <div>
        <h2 className="text-xs font-mono uppercase tracking-wider text-brand-muted mb-3 flex items-center gap-2">
          <Layers className="w-4 h-4 text-accent-primary" aria-hidden="true" />
          Registered MCP Servers ({mcpServers.length})
        </h2>

        {isMCPLoading ? (
          <div className={EMPTY_CLS}>Loading MCP servers...</div>
        ) : mcpServers.length === 0 ? (
          <div className={EMPTY_CLS}>No MCP servers registered.</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {mcpServers.map((srv) => (
              <div key={srv.id} className={`${CARD_CLS} p-4 flex flex-col justify-between`}>
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <div>
                      <h3 className="text-sm font-semibold text-brand-title">{srv.name}</h3>
                      <span className="text-xs font-mono text-brand-muted">{srv.slug}</span>
                    </div>
                    <Badge variant={srv.is_active ? 'success' : 'neutral'}>
                      {srv.is_active ? 'Active' : 'Inactive'}
                    </Badge>
                  </div>

                  <div className="space-y-1.5 text-xs font-mono my-3">
                    <div className="text-brand-muted flex justify-between">
                      <span>Spec Release:</span>
                      <span className="text-accent-primary font-semibold">
                        {srv.protocol_version || '2026-07-28'}
                      </span>
                    </div>
                    <div className="text-brand-muted flex justify-between">
                      <span>Transport:</span>
                      <span className="text-brand-body uppercase">{srv.transport_type}</span>
                    </div>
                    {srv.endpoint_url && (
                      <div
                        className="text-brand-muted flex justify-between truncate"
                        title={srv.endpoint_url}
                      >
                        <span>Endpoint:</span>
                        <span className="text-accent-primary truncate max-w-[160px]">
                          {srv.endpoint_url}
                        </span>
                      </div>
                    )}
                    <div className="text-brand-muted flex justify-between">
                      <span>Tools Registered:</span>
                      <span className="text-status-success font-bold">
                        {toolCountByServer.get(srv.id) ?? 0}
                      </span>
                    </div>
                  </div>
                </div>

                {canWriteOrg && (
                  <div className="pt-3 border-t border-border-subtle flex flex-wrap justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => onEditServer(srv)}
                      className="flex items-center gap-1.5 px-2.5 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
                    >
                      <Settings className="w-3 h-3" aria-hidden="true" />
                      Edit Spec
                    </button>
                    <button
                      type="button"
                      onClick={() => onSetByok(srv.id)}
                      className="flex items-center gap-1.5 px-2.5 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
                    >
                      <Plus className="w-3 h-3" aria-hidden="true" />
                      Set BYOK
                    </button>
                    <button
                      type="button"
                      onClick={() => onSyncServer(srv.id)}
                      disabled={syncingServerId === srv.id}
                      className="flex items-center gap-1.5 px-2.5 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
                    >
                      <RefreshCw className={`w-3 h-3 ${syncingServerId === srv.id ? 'animate-spin' : ''}`} />
                      Sync Schema
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div>
        <h2 className="text-xs font-mono uppercase tracking-wider text-brand-muted mb-3 flex items-center gap-2">
          <Layers className="w-4 h-4 text-accent-primary" aria-hidden="true" />
          Curated MCP Toolsets ({mcpToolsets.length})
        </h2>
        {mcpToolsets.length === 0 ? (
          <div className="p-4 bg-surface-base border border-border-subtle rounded-lg text-center text-xs text-brand-muted">
            No curated toolsets defined yet. Use &quot;Create Toolset&quot; to bundle discovered MCP tools under a dedicated{' '}
            <code className="font-mono text-accent-primary">/mcp/toolsets/{'{slug}'}</code> endpoint.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {mcpToolsets.map((ts) => (
              <div key={ts.id} className={`${CARD_CLS} p-4 flex items-center justify-between`}>
                <div>
                  <h3 className="text-sm font-semibold text-brand-title">{ts.name}</h3>
                  <span className="text-xs font-mono text-brand-muted">
                    /mcp/toolsets/{ts.slug} ({ts.tool_ids?.length ?? 0} tools)
                  </span>
                </div>
                <Badge variant={ts.is_active ? 'success' : 'neutral'}>
                  {ts.is_active ? 'Active' : 'Inactive'}
                </Badge>
              </div>
            ))}
          </div>
        )}
      </div>

      <div>
        <h2 className="text-xs font-mono uppercase tracking-wider text-brand-muted mb-3 flex items-center gap-2">
          <Settings className="w-4 h-4 text-status-success" aria-hidden="true" />
          Discovered Tool Schemas ({filteredTools.length})
        </h2>

        {isToolsLoading ? (
          <div className={EMPTY_CLS}>Discovering tools from active MCP runtimes...</div>
        ) : filteredTools.length === 0 ? (
          <div className="p-6 bg-surface-base border border-border-subtle rounded-lg text-center text-xs text-brand-muted font-mono">
            No tools discovered matching current search filter.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {filteredTools.map((tool, idx) => (
              <div
                key={tool.id || `${tool.server_id || 'srv'}:${tool.name || idx}`}
                className={`${CARD_CLS} p-4 flex flex-col justify-between hover:border-border-strong transition`}
              >
                <div>
                  <div className="flex items-center gap-2 mb-2">
                    <Settings className="w-4 h-4 text-accent-primary shrink-0" />
                    <h3
                      className="text-xs font-bold font-mono text-brand-title truncate"
                      title={tool.name}
                    >
                      {tool.name}
                    </h3>
                  </div>
                  <p className="text-xs text-brand-muted line-clamp-2 mb-3">
                    {tool.description || 'No tool description provided.'}
                  </p>
                </div>

                <div className="pt-2 border-t border-border-subtle flex justify-between items-center">
                  <span className="text-xs text-brand-muted font-mono">
                    {tool.input_schema?.properties
                      ? `${Object.keys(tool.input_schema.properties).length} params`
                      : '0 params'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedTool(tool)}
                    className="px-2 py-0.5 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
                  >
                    Inspect Schema
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {selectedTool && (
        <Modal
          title={`MCP Tool: ${selectedTool.name}`}
          isOpen={!!selectedTool}
          onClose={() => setSelectedTool(null)}
          size="lg"
        >
          <div className="space-y-4">
            <div>
              <span className="text-xs text-brand-muted font-mono block mb-1">Description:</span>
              <p className="text-xs text-brand-body bg-surface-code border border-border-subtle rounded p-3 font-mono">
                {selectedTool.description || 'No description available'}
              </p>
            </div>

            <div>
              <span className="text-xs text-brand-muted font-mono block mb-1">
                Input JSON Schema:
              </span>
              <CodeBlock
                code={JSON.stringify(selectedTool.input_schema || {}, null, 2)}
                language="json"
              />
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
