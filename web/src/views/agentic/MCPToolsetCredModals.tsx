import React, { useState } from 'react';
import { adminApi } from '../../api/admin';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, INPUT_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import type { MCPServer, MCPTool } from '../../types';

interface McpToolsetCredModalsProps {
  activeOrgId: string;
  mcpServers: MCPServer[];
  mcpTools: MCPTool[];
  showToolsetModal: boolean;
  onCloseToolsetModal: () => void;
  onCreateToolset: (payload: Parameters<typeof adminApi.createMCPToolset>[1]) => void;
  isCreatingToolset: boolean;
  createToolsetError: unknown;
  showCredModal: boolean;
  initialCredServerId: string;
  onCloseCredModal: () => void;
  onSaveUserCred: (payload: Parameters<typeof adminApi.setMCPUserCredential>[1]) => void;
  isSavingUserCred: boolean;
  saveUserCredError: unknown;
}

export const McpToolsetCredModals: React.FC<McpToolsetCredModalsProps> = ({
  activeOrgId,
  mcpServers,
  mcpTools,
  showToolsetModal,
  onCloseToolsetModal,
  onCreateToolset,
  isCreatingToolset,
  createToolsetError,
  showCredModal,
  initialCredServerId,
  onCloseCredModal,
  onSaveUserCred,
  isSavingUserCred,
  saveUserCredError,
}) => {
  const [tsName, setTsName] = useState('');
  const [tsSlug, setTsSlug] = useState('');
  const [tsSelectedToolIds, setTsSelectedToolIds] = useState<string[]>([]);
  const [tsManualToolIds, setTsManualToolIds] = useState('');

  const [prevShowToolsetModal, setPrevShowToolsetModal] = useState(showToolsetModal);
  const [prevCredKey, setPrevCredKey] = useState(`${showCredModal}:${initialCredServerId}`);
  const [credServerId, setCredServerId] = useState(initialCredServerId);
  const [credUserId, setCredUserId] = useState('');
  const [credToken, setCredToken] = useState('');

  if (showToolsetModal !== prevShowToolsetModal) {
    setPrevShowToolsetModal(showToolsetModal);
    if (showToolsetModal) {
      setTsName('');
      setTsSlug('');
      setTsSelectedToolIds([]);
      setTsManualToolIds('');
    }
  }

  const credKey = `${showCredModal}:${initialCredServerId}`;
  if (credKey !== prevCredKey) {
    setPrevCredKey(credKey);
    if (showCredModal) {
      setCredServerId(initialCredServerId);
      setCredUserId('');
      setCredToken('');
    }
  }

  const toggleToolSelection = (toolId: string) => {
    setTsSelectedToolIds((prev) =>
      prev.includes(toolId) ? prev.filter((id) => id !== toolId) : [...prev, toolId]
    );
  };

  return (
    <>
      <FormModal
        open={showToolsetModal}
        onClose={onCloseToolsetModal}
        title="Create Curated MCP Toolset"
        description="Bundle specific MCP tools into a curated `/mcp/toolsets/{slug}` endpoint."
        maxWidth="lg"
        onSubmit={() => {
          if (!tsName.trim() || !tsSlug.trim()) return;
          const manual = tsManualToolIds
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          onCreateToolset({
            org_id: activeOrgId || undefined,
            name: tsName.trim(),
            slug: tsSlug.trim(),
            tool_ids: Array.from(new Set([...tsSelectedToolIds, ...manual])),
          });
        }}
        pending={isCreatingToolset}
        disabled={!tsName.trim() || !tsSlug.trim()}
        submitLabel="Create Toolset"
        busyLabel="Creating..."
      >
        {Boolean(createToolsetError) && (
          <ErrorAlert error={createToolsetError} title="Failed to create MCP toolset" />
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Toolset Name *">
            <input
              id="mcp-toolset-name"
              name="toolsetName"
              aria-label="Toolset Name"
              type="text"
              required
              value={tsName}
              onChange={(e) => setTsName(e.target.value)}
              placeholder="Read-Only DevOps Tools"
              className={INPUT_CLS}
            />
          </Field>
          <Field label="Slug *">
            <input
              id="mcp-toolset-slug"
              name="toolsetSlug"
              aria-label="Toolset Slug"
              type="text"
              required
              value={tsSlug}
              onChange={(e) => setTsSlug(e.target.value)}
              placeholder="devops-readonly"
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
        {mcpTools.length > 0 && (
          <Field label={`Select Discovered Tools (${tsSelectedToolIds.length} selected)`}>
            <div className="p-2 bg-surface-elevated/40 border border-border-subtle rounded-lg space-y-1.5">
              {mcpTools.map((tool: any, i: number) => {
                const tid = tool.id || tool.name || String(i);
                const cbId = `mcp-toolset-tool-${i}`;
                return (
                  <label
                    key={tid}
                    htmlFor={cbId}
                    className="flex items-center gap-2 text-xs font-mono text-brand-body"
                  >
                    <input
                      id={cbId}
                      name={`toolSelection_${i}`}
                      type="checkbox"
                      checked={tsSelectedToolIds.includes(tid)}
                      onChange={() => toggleToolSelection(tid)}
                    />
                    <span className="truncate">{tool.name}</span>
                    {tool.id && <span className="text-[10px] text-brand-muted">({tool.id})</span>}
                  </label>
                );
              })}
            </div>
          </Field>
        )}
        <Field label="Tool IDs (comma-separated, optional)">
          <input
            id="mcp-toolset-manual-ids"
            name="manualToolIds"
            aria-label="Tool IDs"
            type="text"
            value={tsManualToolIds}
            onChange={(e) => setTsManualToolIds(e.target.value)}
            placeholder="mcp_tool_1, mcp_tool_2"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </FormModal>

      <FormModal
        open={showCredModal}
        onClose={onCloseCredModal}
        title="Set MCP User BYOK Credential"
        description="Store a Vault-encrypted per-user BYOK token for an upstream MCP server."
        onSubmit={() => {
          if (!credServerId.trim() || !credUserId.trim() || !credToken.trim()) return;
          onSaveUserCred({
            org_id: activeOrgId || undefined,
            server_id: credServerId.trim(),
            user_id: credUserId.trim(),
            token: credToken.trim(),
          });
        }}
        pending={isSavingUserCred}
        disabled={!credServerId.trim() || !credUserId.trim() || !credToken.trim()}
        submitLabel="Save Credential"
        busyLabel="Saving..."
      >
        {Boolean(saveUserCredError) && (
          <ErrorAlert error={saveUserCredError} title="Failed to save MCP user credential" />
        )}
        <input id="mcp-user-cred-username" name="username" type="text" autoComplete="username" value={credUserId || 'mcp-user'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
        <Field label="MCP Server ID *">
          {mcpServers.length > 0 ? (
            <select
              id="mcp-user-cred-server-select"
              name="credServerId"
              aria-label="MCP Server ID"
              required
              value={credServerId}
              onChange={(e) => setCredServerId(e.target.value)}
              className={INPUT_CLS}
            >
              <option value="">Select MCP Server...</option>
              {mcpServers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.id})
                </option>
              ))}
            </select>
          ) : (
            <input
              id="mcp-user-cred-server-input"
              name="credServerId"
              aria-label="MCP Server ID"
              type="text"
              required
              value={credServerId}
              onChange={(e) => setCredServerId(e.target.value)}
              placeholder="mcp_srv_..."
              className={MONO_INPUT_CLS}
            />
          )}
        </Field>
        <Field label="User ID *">
          <input
            id="mcp-user-cred-user-id"
            name="credUserId"
            aria-label="User ID"
            type="text"
            required
            value={credUserId}
            onChange={(e) => setCredUserId(e.target.value)}
            placeholder="usr_..."
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="User Token (Vault Encrypted) *">
          <input
            id="mcp-user-cred-token"
            name="credToken"
            aria-label="User Token"
            autoComplete="new-password"
            type="password"
            required
            value={credToken}
            onChange={(e) => setCredToken(e.target.value)}
            placeholder="ghp_... or OAuth bearer token"
            className={MONO_INPUT_CLS}
          />
        </Field>
      </FormModal>
    </>
  );
};
