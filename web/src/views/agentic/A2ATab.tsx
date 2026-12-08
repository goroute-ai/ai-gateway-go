import React from 'react';
import { Badge } from '../../components/common/Badge';
import { CARD_CLS } from '../../components/common/Modal';
import type { A2AAgent } from '../../types';
import { AlertTriangle, Bot, CheckCircle2, Zap } from 'lucide-react';

interface A2aTabProps {
  agents: A2AAgent[];
  isLoading: boolean;
  searchFilter: string;
  canWriteOrg: boolean;
  togglingAgentId: string | null;
  onToggleKillSwitch: (agent: A2AAgent, killed: boolean) => void;
}

export const A2aTab: React.FC<A2aTabProps> = ({
  agents,
  isLoading,
  searchFilter,
  canWriteOrg,
  togglingAgentId,
  onToggleKillSwitch,
}) => {
  const filteredAgents = agents.filter((a) => {
    if (!searchFilter.trim()) return true;
    const term = searchFilter.toLowerCase();
    return (
      a.name?.toLowerCase().includes(term) ||
      a.slug?.toLowerCase().includes(term) ||
      a.endpoint_url?.toLowerCase().includes(term)
    );
  });

  return (
    <div className="space-y-4">
      <div className={`${CARD_CLS} overflow-hidden`}>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-surface-elevated text-brand-muted uppercase text-[10px] tracking-wider border-b border-border-subtle">
              <tr>
                <th scope="col" className="px-4 py-3">Agent Identity</th>
                <th scope="col" className="px-4 py-3">Mesh Slug</th>
                <th scope="col" className="px-4 py-3">Destination Endpoint</th>
                <th scope="col" className="px-4 py-3">Discovery</th>
                <th scope="col" className="px-4 py-3">State</th>
                {canWriteOrg && <th scope="col" className="px-4 py-3 text-right">Emergency Kill-Switch</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {isLoading ? (
                <tr>
                  <td
                    colSpan={canWriteOrg ? 6 : 5}
                    className="px-4 py-8 text-center text-brand-muted"
                  >
                    Loading registered A2A mesh agents...
                  </td>
                </tr>
              ) : filteredAgents.length === 0 ? (
                <tr>
                  <td
                    colSpan={canWriteOrg ? 6 : 5}
                    className="px-4 py-8 text-center text-brand-muted"
                  >
                    No A2A agents registered in this mesh.
                  </td>
                </tr>
              ) : (
                filteredAgents.map((agent) => (
                  <tr key={agent.id} className="hover:bg-surface-elevated/40 transition">
                    <td className="px-4 py-3 text-brand-title font-semibold flex items-center gap-2">
                      <Bot className="w-4 h-4 text-accent-primary" />
                      {agent.name}
                    </td>
                    <td className="px-4 py-3 text-brand-muted">{agent.slug}</td>
                    <td
                      className="px-4 py-3 text-brand-body truncate max-w-[200px]"
                      title={agent.endpoint_url}
                    >
                      {agent.endpoint_url}
                    </td>
                    <td className="px-4 py-3">
                      {agent.is_public ? (
                        <Badge variant="warning">Public</Badge>
                      ) : (
                        <Badge variant="neutral">Private</Badge>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {agent.is_killed ? (
                        <Badge variant="danger">
                          <span className="flex items-center gap-1">
                            <AlertTriangle className="w-3 h-3" /> KILL-SWITCHED
                          </span>
                        </Badge>
                      ) : agent.is_active ? (
                        <Badge variant="success">
                          <span className="flex items-center gap-1">
                            <CheckCircle2 className="w-3 h-3" /> ACTIVE ROUTING
                          </span>
                        </Badge>
                      ) : (
                        <Badge variant="neutral">INACTIVE</Badge>
                      )}
                    </td>
                    {canWriteOrg && (
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => onToggleKillSwitch(agent, !agent.is_killed)}
                          disabled={togglingAgentId === agent.id}
                          className={`px-3 py-1 rounded text-xs font-mono font-medium border transition inline-flex items-center gap-1.5 hover:opacity-90 ${
                            agent.is_killed ? 'status-success' : 'status-danger'
                          }`}
                        >
                          <Zap className="w-3 h-3" />
                          {agent.is_killed ? 'Revive Agent' : 'Kill Agent'}
                        </button>
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
