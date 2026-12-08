import React from 'react';
import { CARD_CLS } from '../../components/common/Modal';
import { Zap } from 'lucide-react';
import type { RequestMetrics } from './types';

interface TelemetryBarProps {
  metrics: RequestMetrics | null;
  onCopy: (text: string) => void;
  onInspectInFinOps?: (id: string) => void;
}

export const TelemetryBar: React.FC<TelemetryBarProps> = ({
  metrics,
  onCopy,
  onInspectInFinOps,
}) => (
  <div className={`${CARD_CLS} p-4 space-y-3`}>
    <h2 className="text-xs font-mono uppercase tracking-wider text-brand-title flex items-center gap-1.5">
      <Zap className="w-3.5 h-3.5 text-status-success" aria-hidden="true" />
      Invocation Telemetry
    </h2>

    {metrics ? (
      <div className="space-y-2 text-xs font-mono">
        {metrics.headers?.requestId && (
          <div className="flex justify-between items-center gap-2 text-brand-muted">
            <span>Request ID:</span>
            <div className="flex items-center gap-1.5 min-w-0">
              <button
                type="button"
                className="text-brand-body text-xs truncate max-w-[150px] hover:text-accent-primary"
                title={`Copy ${metrics.headers.requestId}`}
                onClick={() => onCopy(metrics.headers!.requestId!)}
              >
                {metrics.headers.requestId.slice(0, 14)}...
              </button>
              {onInspectInFinOps && (
                <button
                  type="button"
                  onClick={() => onInspectInFinOps(metrics.headers!.requestId!)}
                  aria-label="Inspect request in FinOps"
                  title="Inspect in FinOps Spend Logs"
                  className="text-accent-primary hover:underline shrink-0"
                >
                  ↗
                </button>
              )}
            </div>
          </div>
        )}
        {metrics.headers?.traceId && (
          <div className="flex justify-between items-center gap-2 text-brand-muted">
            <span>Trace ID:</span>
            <div className="flex items-center gap-1.5 min-w-0">
              <button
                type="button"
                className="text-accent-primary text-xs truncate max-w-[150px] hover:underline"
                title={`Copy ${metrics.headers.traceparent || metrics.headers.traceId}`}
                onClick={() => onCopy(metrics.headers!.traceId!)}
              >
                {metrics.headers.traceId.slice(0, 16)}...
              </button>
              {onInspectInFinOps && (
                <button
                  type="button"
                  onClick={() => onInspectInFinOps(metrics.headers!.traceId!)}
                  aria-label="Inspect trace in FinOps"
                  title="Inspect trace in FinOps Spend Logs"
                  className="text-accent-primary hover:underline shrink-0"
                >
                  ↗
                </button>
              )}
            </div>
          </div>
        )}
        {[
          metrics.headers?.provider && [
            'Upstream Provider:',
            metrics.headers.provider,
            'text-brand-body capitalize font-medium',
          ],
          ['Target Model:', metrics.model, 'text-accent-primary font-medium'],
          metrics.headers?.cache && [
            'Response Cache:',
            metrics.headers.cacheType
              ? `${metrics.headers.cache} (${metrics.headers.cacheType})`
              : metrics.headers.cache,
            metrics.headers.cache === 'HIT' ? 'text-status-success font-bold' : 'text-brand-muted',
          ],
          metrics.headers?.cacheSimilarity && [
            'Cache Similarity:',
            metrics.headers.cacheSimilarity,
            'text-status-success font-medium',
          ],
          metrics.headers?.tokenEstimate !== undefined && [
            'Estimated Tokens:',
            String(metrics.headers.tokenEstimate),
            'text-brand-body',
          ],
          metrics.headers?.costMicros !== undefined && [
            'Estimated Cost:',
            `$${(metrics.headers.costMicros / 1_000_000).toFixed(6)} (${metrics.headers.costMicros} µ$)`,
            'text-status-success font-bold',
          ],
          metrics.headers?.guardrailAction && [
            'Guardrail Action:',
            metrics.headers.guardrailAction,
            'text-status-warning font-semibold uppercase',
          ],
          metrics.headers?.routeReason && [
            'Route Reason:',
            metrics.headers.routeReason,
            'text-accent-primary font-medium truncate max-w-[150px]',
          ],
          metrics.headers?.fallbackAttempted && [
            'Fallback Attempted:',
            metrics.headers.fallbackAttempted,
            metrics.headers.fallbackAttempted === 'true'
              ? 'text-status-warning font-bold'
              : 'text-brand-muted',
          ],
          metrics.headers?.streamContinued && [
            'Stream Continued:',
            metrics.headers.streamContinued,
            metrics.headers.streamContinued === 'true'
              ? 'text-status-warning font-bold'
              : 'text-brand-muted',
          ],
          metrics.headers?.routingMicros !== undefined &&
            !isNaN(metrics.headers.routingMicros) && [
              'Routing Overhead:',
              `${metrics.headers.routingMicros} µs`,
              'text-brand-body',
            ],
          metrics.headers?.tierStepdowns !== undefined &&
            !isNaN(metrics.headers.tierStepdowns) && [
              'Tier Stepdowns:',
              String(metrics.headers.tierStepdowns),
              'text-brand-body',
            ],
          metrics.headers?.mcpToolsExecuted && [
            'MCP Tools Executed:',
            metrics.headers.mcpToolsExecuted,
            'text-accent-primary font-semibold truncate max-w-[150px]',
          ],
          metrics.headers?.mcpRounds !== undefined &&
            !isNaN(metrics.headers.mcpRounds) && [
              'MCP Rounds:',
              String(metrics.headers.mcpRounds),
              'text-brand-body',
            ],
          ['Total Latency:', `${metrics.latencyMs} ms`, 'text-brand-body font-bold'],
          metrics.ttftMs && [
            'Time-To-First-Token:',
            `${metrics.ttftMs} ms`,
            'text-status-success font-bold',
          ],
          metrics.usage && [
            'Tokens (P/C/Tot):',
            `${metrics.usage.prompt_tokens}/${metrics.usage.completion_tokens}/${metrics.usage.total_tokens}`,
            'text-brand-body',
          ],
          metrics.streamed
            ? ['Stream Chunks:', `${metrics.chunkCount} SSE events`, 'text-brand-body']
            : ['Response Mode:', 'JSON (non-streaming)', 'text-brand-body'],
        ]
          .filter((x): x is [string, string, string] => Boolean(x))
          .map(([label, val, cls]) => (
            <div key={label} className="flex justify-between text-brand-muted">
              <span>{label}</span>
              <span className={cls}>{val}</span>
            </div>
          ))}
        <div className="pt-1.5 border-t border-border-subtle text-xs text-brand-muted">
          Ledger: Recorded under active virtual key.
        </div>
      </div>
    ) : (
      <div className="text-xs text-brand-muted font-mono py-2 text-center">
        Awaiting first streaming request...
      </div>
    )}
  </div>
);
