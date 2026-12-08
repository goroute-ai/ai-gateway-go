import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, Circle, X, ArrowRight, Terminal } from 'lucide-react';
import { adminApi } from '../../api/admin';
import { queryKeys } from '../../api/queryKeys';
import { useAuth } from '../../context/AuthContext';
import { usePermissions } from '../../hooks/usePermissions';
import { CodeBlock } from '../common/CodeBlock';
import type { NavView } from '../layout/navMeta';

const DISMISS_KEY = 'goroute_quickstart_dismissed';

function readDismissed(): boolean {
  try {
    return window.localStorage.getItem(DISMISS_KEY) === '1';
  } catch {
    return false;
  }
}

export interface QuickstartCardProps {
  totalRequests: number;
  onNavigate?: (view: NavView) => void;
}

export const QuickstartCard: React.FC<QuickstartCardProps> = ({
  totalRequests,
  onNavigate,
}) => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId } = useAuth();
  const { canWriteOrg } = usePermissions();
  const [dismissed, setDismissed] = useState<boolean>(readDismissed);

  const enabled = isUnlocked && !!activeOrgId && canWriteOrg && !dismissed;

  const credsQ = useQuery({
    queryKey: queryKeys.credentials(sessionVersion, activeOrgId),
    queryFn: () => adminApi.listCredentials(adminKey, activeOrgId),
    enabled,
    staleTime: 60000,
    retry: false,
  });
  const groupsQ = useQuery({
    queryKey: queryKeys.modelGroups(sessionVersion, activeOrgId),
    queryFn: () => adminApi.listModelGroups(adminKey, activeOrgId),
    enabled,
    staleTime: 60000,
    retry: false,
  });
  const keysQ = useQuery({
    queryKey: queryKeys.keys(sessionVersion, activeOrgId, 'quickstart'),
    queryFn: () => adminApi.listKeys(adminKey, activeOrgId),
    enabled,
    staleTime: 60000,
    retry: false,
  });

  if (!enabled || credsQ.isLoading || groupsQ.isLoading || keysQ.isLoading) return null;
  if (credsQ.isError || groupsQ.isError || keysQ.isError) return null;

  const hasCreds = (credsQ.data?.data?.length ?? 0) > 0;
  const hasGroups = (groupsQ.data?.data?.length ?? 0) > 0;
  const hasKeys = (keysQ.data?.data?.length ?? 0) > 0;
  const hasTraffic = totalRequests > 0;

  if (hasCreds && hasGroups && hasKeys && hasTraffic) return null;

  const handleDismiss = () => {
    setDismissed(true);
    try {
      window.localStorage.setItem(DISMISS_KEY, '1');
    } catch {
      // Ignore storage restrictions.
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const curlSnippet = `curl ${origin}/v1/chat/completions \\\n  -H "Authorization: Bearer $GOROUTE_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"model":"fast","messages":[{"role":"user","content":"Hello"}]}'`;

  const steps: Array<{
    id: string;
    title: string;
    detail: string;
    done: boolean;
    view: NavView;
    cta: string;
  }> = [
    {
      id: 'cred',
      title: '1. Connect Provider',
      detail: 'Add an upstream OpenAI, Anthropic, Gemini, Groq, or Ollama credential.',
      done: hasCreds,
      view: 'credentials',
      cta: 'Credentials Vault',
    },
    {
      id: 'alias',
      title: '2. Configure Routing Alias',
      detail: 'Map an alias like "fast" or "reasoning" to one or more deployments.',
      done: hasGroups,
      view: 'models',
      cta: 'Models & Routing',
    },
    {
      id: 'key',
      title: '3. Issue Virtual Key',
      detail: 'Mint a budgeted virtual API key scoped to your team or workload.',
      done: hasKeys,
      view: 'keys',
      cta: 'Virtual Keys',
    },
    {
      id: 'call',
      title: '4. Send First Request',
      detail: 'Test streaming inference in Playground or via the OpenAI-compatible API.',
      done: hasTraffic,
      view: 'playground',
      cta: 'Playground',
    },
  ];

  const completed = steps.filter((s) => s.done).length;

  return (
    <section
      aria-label="Quickstart checklist"
      className="p-5 rounded-xl border border-accent-primary/30 bg-surface-base space-y-4"
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-brand-title flex items-center gap-2">
            <Terminal className="w-4 h-4 text-accent-primary" aria-hidden="true" />
            Quickstart: First Inference Call ({completed}/4 complete)
          </h2>
          <p className="text-xs text-brand-muted mt-0.5">
            Finish setup for <span className="font-mono text-brand-body">{activeOrgId}</span> to start routing requests.
          </p>
        </div>
        <button
          type="button"
          onClick={handleDismiss}
          aria-label="Dismiss quickstart checklist"
          className="p-1 rounded text-brand-muted hover:text-brand-title hover:bg-surface-elevated transition-colors"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {steps.map((s) => (
          <div
            key={s.id}
            className="p-3 rounded-lg bg-surface-elevated/60 border border-border-subtle flex flex-col justify-between gap-2.5"
          >
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-brand-title">
                {s.done ? (
                  <CheckCircle2 className="w-4 h-4 text-status-success shrink-0" aria-hidden="true" />
                ) : (
                  <Circle className="w-4 h-4 text-brand-muted shrink-0" aria-hidden="true" />
                )}
                <span>{s.title}</span>
              </div>
              <p className="text-xs text-brand-muted">{s.detail}</p>
            </div>
            {onNavigate && !s.done && (
              <button
                type="button"
                onClick={() => onNavigate(s.view)}
                className="inline-flex items-center gap-1 text-xs font-medium text-accent-primary hover:underline self-start"
              >
                <span>Open {s.cta}</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </button>
            )}
          </div>
        ))}
      </div>

      <CodeBlock code={curlSnippet} language="bash" />
    </section>
  );
};
