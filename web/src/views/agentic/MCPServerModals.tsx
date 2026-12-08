import React, { useState } from 'react';
import { adminApi } from '../../api/admin';
import { ErrorAlert } from '../../components/common/ErrorAlert';
import { Field, FormModal, INPUT_CLS, MONO_INPUT_CLS } from '../../components/common/Modal';
import type { MCPServer, MCPSpecInfo } from '../../types';

const MCP_TRANSPORTS = ['streamable_http', 'http_sse_2024', 'stdio', 'openapi'] as const;

const SpecTransportFields: React.FC<{
  idPrefix: string;
  specs: MCPSpecInfo[];
  protocol: string;
  onProtocolChange: (v: string) => void;
  transport: string;
  onTransportChange: (v: string) => void;
}> = ({ idPrefix, specs, protocol, onProtocolChange, transport, onTransportChange }) => (
  <>
    <Field label="Protocol Version">
      <select
        id={`${idPrefix}-protocol`}
        name={`${idPrefix}Protocol`}
        aria-label="Protocol Version"
        value={protocol}
        onChange={(e) => {
          const ver = e.target.value;
          onProtocolChange(ver);
          const meta = specs.find((s) => s.version === ver);
          if (meta?.default_transport && transport !== 'stdio' && transport !== 'openapi') {
            onTransportChange(meta.default_transport);
          }
        }}
        className={INPUT_CLS}
      >
        {(specs.length ? specs : [{ version: '2026-07-28', label: '2026-07-28' }]).map((s) => (
          <option key={s.version} value={s.version}>
            {s.label}
          </option>
        ))}
      </select>
    </Field>
    <Field label="Transport">
      <select
        id={`${idPrefix}-transport`}
        name={`${idPrefix}Transport`}
        aria-label="Transport"
        value={transport}
        onChange={(e) => onTransportChange(e.target.value)}
        className={INPUT_CLS}
      >
        {MCP_TRANSPORTS.map((t) => (
          <option key={t} value={t}>
            {t}
          </option>
        ))}
      </select>
    </Field>
  </>
);

interface McpServerModalsProps {
  activeOrgId: string;
  availableSpecs: MCPSpecInfo[];
  showServerModal: boolean;
  onCloseServerModal: () => void;
  onCreateServer: (payload: Parameters<typeof adminApi.createMCPServer>[1]) => void;
  isCreatingServer: boolean;
  createServerError: unknown;
  editingServer: MCPServer | null;
  onCloseEditServer: () => void;
  onUpdateServer: (payload: {
    serverId: string;
    payload: Parameters<typeof adminApi.updateMCPServer>[2];
  }) => void;
  isUpdatingServer: boolean;
  updateServerError: unknown;
}

export const McpServerModals: React.FC<McpServerModalsProps> = ({
  activeOrgId,
  availableSpecs,
  showServerModal,
  onCloseServerModal,
  onCreateServer,
  isCreatingServer,
  createServerError,
  editingServer,
  onCloseEditServer,
  onUpdateServer,
  isUpdatingServer,
  updateServerError,
}) => {
  const [srvName, setSrvName] = useState('');
  const [srvSlug, setSrvSlug] = useState('');
  const [srvEndpoint, setSrvEndpoint] = useState('');
  const [srvProtocol, setSrvProtocol] = useState('2026-07-28');
  const [srvTransport, setSrvTransport] = useState('streamable_http');
  const [srvAuthType, setSrvAuthType] = useState('none');
  const [srvAuthSecret, setSrvAuthSecret] = useState('');
  const [srvStaticHeaders, setSrvStaticHeaders] = useState('');
  const [srvOAuthEndpoint, setSrvOAuthEndpoint] = useState('');
  const [srvOAuthClientId, setSrvOAuthClientId] = useState('');
  const [srvOAuthScopes, setSrvOAuthScopes] = useState('');
  const [srvPinnedHash, setSrvPinnedHash] = useState('');
  const [srvFormError, setSrvFormError] = useState<string | null>(null);

  const [prevShowServerModal, setPrevShowServerModal] = useState(showServerModal);
  const [prevEditingServer, setPrevEditingServer] = useState<MCPServer | null>(null);
  const [editSrvName, setEditSrvName] = useState('');
  const [editSrvEndpoint, setEditSrvEndpoint] = useState('');
  const [editSrvAuthSecret, setEditSrvAuthSecret] = useState('');
  const [editSrvPinnedHash, setEditSrvPinnedHash] = useState('');
  const [editSrvProtocol, setEditSrvProtocol] = useState('2026-07-28');
  const [editSrvTransport, setEditSrvTransport] = useState('streamable_http');
  const [editSrvActive, setEditSrvActive] = useState(true);

  if (showServerModal !== prevShowServerModal) {
    setPrevShowServerModal(showServerModal);
    if (showServerModal) {
      setSrvName('');
      setSrvSlug('');
      setSrvEndpoint('');
      setSrvProtocol('2026-07-28');
      setSrvTransport('streamable_http');
      setSrvAuthType('none');
      setSrvAuthSecret('');
      setSrvStaticHeaders('');
      setSrvOAuthEndpoint('');
      setSrvOAuthClientId('');
      setSrvOAuthScopes('');
      setSrvPinnedHash('');
      setSrvFormError(null);
    }
  }

  if (editingServer !== prevEditingServer) {
    setPrevEditingServer(editingServer);
    if (editingServer) {
      setEditSrvName(editingServer.name || '');
      setEditSrvEndpoint(editingServer.endpoint_url || '');
      setEditSrvAuthSecret('');
      setEditSrvPinnedHash(editingServer.pinned_tool_hash || '');
      setEditSrvProtocol(editingServer.protocol_version || '2026-07-28');
      setEditSrvTransport(editingServer.transport_type || 'streamable_http');
      setEditSrvActive(editingServer.is_active);
    }
  }

  return (
    <>
      <FormModal
        open={showServerModal}
        onClose={onCloseServerModal}
        title="Register Upstream MCP Server"
        description="Connect a Model Context Protocol server to discover and govern callable tools."
        maxWidth="lg"
        onSubmit={() => {
          if (!srvName.trim() || !srvSlug.trim() || !srvEndpoint.trim()) return;
          setSrvFormError(null);
          let parsedHeaders: Record<string, string> | undefined;
          if (srvStaticHeaders.trim()) {
            try {
              const raw = JSON.parse(srvStaticHeaders);
              if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
                setSrvFormError('Static headers must be a JSON object of key/value strings.');
                return;
              }
              parsedHeaders = Object.fromEntries(
                Object.entries(raw).map(([k, v]) => [k, String(v)])
              );
            } catch {
              setSrvFormError('Invalid JSON syntax in Static Headers.');
              return;
            }
          }
          const scopes = srvOAuthScopes
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          onCreateServer({
            org_id: activeOrgId || undefined,
            name: srvName.trim(),
            slug: srvSlug.trim(),
            endpoint_url: srvEndpoint.trim(),
            protocol_version: srvProtocol,
            transport_type: srvTransport,
            auth_type: srvAuthType,
            auth_secret: srvAuthSecret.trim() || undefined,
            static_headers: parsedHeaders,
            oauth2_endpoint:
              srvAuthType === 'oauth2' ? srvOAuthEndpoint.trim() || undefined : undefined,
            oauth2_client_id:
              srvAuthType === 'oauth2' ? srvOAuthClientId.trim() || undefined : undefined,
            oauth2_scopes: srvAuthType === 'oauth2' && scopes.length > 0 ? scopes : undefined,
            pinned_tool_hash: srvPinnedHash.trim() || undefined,
          });
        }}
        pending={isCreatingServer}
        disabled={!srvName.trim() || !srvSlug.trim() || !srvEndpoint.trim()}
        submitLabel="Register Server"
        busyLabel="Registering..."
      >
        {srvFormError && <ErrorAlert error={srvFormError} title="Invalid MCP server input" />}
        {Boolean(createServerError) && (
          <ErrorAlert error={createServerError} title="Failed to register MCP server" />
        )}
        <input id="mcp-server-username" name="username" type="text" autoComplete="username" value={srvSlug || 'mcp-server'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
        <div className="grid grid-cols-2 gap-3">
          <Field label="Server Name *">
            <input
              id="mcp-server-name"
              name="serverName"
              aria-label="Server Name"
              type="text"
              required
              value={srvName}
              onChange={(e) => setSrvName(e.target.value)}
              placeholder="GitHub Enterprise MCP"
              className={INPUT_CLS}
            />
          </Field>
          <Field label="Slug *">
            <input
              id="mcp-server-slug"
              name="serverSlug"
              aria-label="Server Slug"
              type="text"
              required
              value={srvSlug}
              onChange={(e) => setSrvSlug(e.target.value)}
              placeholder="github-mcp"
              className={MONO_INPUT_CLS}
            />
          </Field>
        </div>
        <Field label="Endpoint URL *">
          <input
            id="mcp-server-endpoint"
            name="serverEndpoint"
            aria-label="Endpoint URL"
            type="text"
            required
            value={srvEndpoint}
            onChange={(e) => setSrvEndpoint(e.target.value)}
            placeholder="https://mcp.internal.example.com/mcp"
            className={MONO_INPUT_CLS}
          />
        </Field>
        <div className="grid grid-cols-3 gap-3">
          <SpecTransportFields
            idPrefix="mcp-create"
            specs={availableSpecs}
            protocol={srvProtocol}
            onProtocolChange={setSrvProtocol}
            transport={srvTransport}
            onTransportChange={setSrvTransport}
          />
          <Field label="Auth Mode">
            <select
              id="mcp-server-auth-type"
              name="serverAuthType"
              aria-label="Auth Mode"
              value={srvAuthType}
              onChange={(e) => setSrvAuthType(e.target.value)}
              className={INPUT_CLS}
            >
              {['none', 'static', 'oauth2', 'delegation', 'vault_jwt'].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </Field>
        </div>
        {srvAuthType !== 'none' && (
          <Field label="Auth Secret / Token (Vault Encrypted)">
            <input
              id="mcp-server-auth-secret"
              name="serverAuthSecret"
              aria-label="Auth Secret or Token"
              autoComplete="new-password"
              type="password"
              value={srvAuthSecret}
              onChange={(e) => setSrvAuthSecret(e.target.value)}
              placeholder="Bearer token or client secret..."
              className={MONO_INPUT_CLS}
            />
          </Field>
        )}
        {srvAuthType === 'oauth2' && (
          <div className="space-y-3 p-3 rounded-lg bg-surface-elevated/40 border border-border-subtle">
            <div className="grid grid-cols-2 gap-3">
              <Field label="OAuth2 Token Endpoint">
                <input
                  id="mcp-server-oauth-endpoint"
                  name="serverOAuthEndpoint"
                  aria-label="OAuth2 Token Endpoint"
                  type="text"
                  value={srvOAuthEndpoint}
                  onChange={(e) => setSrvOAuthEndpoint(e.target.value)}
                  placeholder="https://auth.example.com/oauth/token"
                  className={MONO_INPUT_CLS}
                />
              </Field>
              <Field label="OAuth2 Client ID">
                <input
                  id="mcp-server-oauth-client-id"
                  name="serverOAuthClientId"
                  aria-label="OAuth2 Client ID"
                  type="text"
                  value={srvOAuthClientId}
                  onChange={(e) => setSrvOAuthClientId(e.target.value)}
                  placeholder="mcp-client-id"
                  className={MONO_INPUT_CLS}
                />
              </Field>
            </div>
            <Field label="OAuth2 Scopes (comma-separated)">
              <input
                id="mcp-server-oauth-scopes"
                name="serverOAuthScopes"
                aria-label="OAuth2 Scopes"
                type="text"
                value={srvOAuthScopes}
                onChange={(e) => setSrvOAuthScopes(e.target.value)}
                placeholder="tools:read, tools:execute"
                className={MONO_INPUT_CLS}
              />
            </Field>
          </div>
        )}
        <Field label="Static Headers JSON (Optional)">
          <textarea
            id="mcp-server-static-headers"
            name="serverStaticHeaders"
            aria-label="Static Headers JSON"
            rows={2}
            value={srvStaticHeaders}
            onChange={(e) => setSrvStaticHeaders(e.target.value)}
            placeholder='{"X-Tenant-Env": "prod"}'
            className={MONO_INPUT_CLS}
          />
        </Field>
        <Field label="Pinned Tool Hash (Optional SHA-256)">
          <input
            id="mcp-server-pinned-hash"
            name="serverPinnedHash"
            aria-label="Pinned Tool Hash"
            type="text"
            value={srvPinnedHash}
            onChange={(e) => setSrvPinnedHash(e.target.value)}
            placeholder="sha256:..."
            className={MONO_INPUT_CLS}
          />
        </Field>
      </FormModal>

      <FormModal
        open={!!editingServer}
        onClose={onCloseEditServer}
        title={editingServer ? `Edit MCP Spec: ${editingServer.name}` : 'Edit MCP Server'}
        description="Update upstream MCP server settings, protocol specification release, and transport driver."
        onSubmit={() => {
          if (!editingServer) return;
          onUpdateServer({
            serverId: editingServer.id,
            payload: {
              ...(editSrvName.trim() ? { name: editSrvName.trim() } : {}),
              ...(editSrvEndpoint.trim() ? { endpoint_url: editSrvEndpoint.trim() } : {}),
              ...(editSrvAuthSecret.trim() ? { auth_secret: editSrvAuthSecret.trim() } : {}),
              ...(editSrvPinnedHash.trim() ? { pinned_tool_hash: editSrvPinnedHash.trim() } : {}),
              protocol_version: editSrvProtocol,
              transport_type: editSrvTransport,
              is_active: editSrvActive,
            },
          });
        }}
        pending={isUpdatingServer}
        disabled={!editSrvName.trim() || !editSrvEndpoint.trim()}
        submitLabel="Save Server Spec"
        busyLabel="Saving..."
      >
        {Boolean(updateServerError) && (
          <ErrorAlert error={updateServerError} title="Failed to update MCP server spec" />
        )}
        <input id="mcp-edit-server-username" name="username" type="text" autoComplete="username" value={editingServer?.slug || 'mcp-server'} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
        <Field label="Server Name *">
          <input id="mcp-edit-server-name" name="editServerName" aria-label="Server Name" type="text" required value={editSrvName} onChange={(e) => setEditSrvName(e.target.value)} className={INPUT_CLS} />
        </Field>
        <Field label="Endpoint URL *">
          <input id="mcp-edit-server-endpoint" name="editServerEndpoint" aria-label="Endpoint URL" type="text" required value={editSrvEndpoint} onChange={(e) => setEditSrvEndpoint(e.target.value)} className={MONO_INPUT_CLS} />
        </Field>
        <SpecTransportFields
          idPrefix="mcp-edit"
          specs={availableSpecs}
          protocol={editSrvProtocol}
          onProtocolChange={setEditSrvProtocol}
          transport={editSrvTransport}
          onTransportChange={setEditSrvTransport}
        />
        <Field label="Auth Secret (optional, leave blank to keep existing)">
          <input id="mcp-edit-server-secret" name="editServerSecret" aria-label="Auth Secret" autoComplete="new-password" type="password" value={editSrvAuthSecret} onChange={(e) => setEditSrvAuthSecret(e.target.value)} placeholder="Leave blank to preserve existing secret" className={MONO_INPUT_CLS} />
        </Field>
        <Field label="Pinned Tool Hash (optional)">
          <input id="mcp-edit-server-hash" name="editServerHash" aria-label="Pinned Tool Hash" type="text" value={editSrvPinnedHash} onChange={(e) => setEditSrvPinnedHash(e.target.value)} placeholder="sha256:..." className={MONO_INPUT_CLS} />
        </Field>
        <label htmlFor="mcp-edit-server-active" className="flex items-center gap-2 text-xs font-mono text-brand-body cursor-pointer">
          <input
            id="mcp-edit-server-active"
            name="editServerActive"
            type="checkbox"
            checked={editSrvActive}
            onChange={(e) => setEditSrvActive(e.target.checked)}
          />
          Server Active
        </label>
      </FormModal>
    </>
  );
};
