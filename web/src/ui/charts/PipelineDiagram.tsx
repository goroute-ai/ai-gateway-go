import React from 'react';
import { ArrowRight } from 'lucide-react';

export interface PipelineStage {
  key: string;
  label: string;
  detail?: string;
  tone?: 'neutral' | 'accent' | 'success' | 'warning';
}

export const PipelineDiagram: React.FC<{
  title: string;
  stages: ReadonlyArray<PipelineStage>;
}> = ({ title, stages }) => {
  const toneCls = (tone?: PipelineStage['tone']) => {
    switch (tone) {
      case 'accent':
        return 'bg-accent-soft border-accent-primary/30 text-accent-primary';
      case 'success':
        return 'status-success';
      case 'warning':
        return 'status-warning';
      default:
        return 'bg-surface-elevated border-border-subtle text-brand-title';
    }
  };

  return (
    <div role="region" aria-label={title} className="space-y-2">
      <ol className="flex flex-wrap items-center gap-2 text-xs">
        {stages.map((stage, idx) => (
          <li key={stage.key} className="flex items-center gap-2">
            <div className={`px-2.5 py-1.5 rounded-lg border ${toneCls(stage.tone)}`}>
              <div className="font-medium leading-tight">{stage.label}</div>
              {stage.detail && (
                <div className="font-mono text-xs opacity-80 mt-0.5">{stage.detail}</div>
              )}
            </div>
            {idx < stages.length - 1 && (
              <ArrowRight className="w-3.5 h-3.5 text-brand-muted shrink-0" aria-hidden="true" />
            )}
          </li>
        ))}
      </ol>
    </div>
  );
};
