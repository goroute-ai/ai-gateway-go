import React from 'react';

export interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon,
  title,
  description,
  action,
  className = '',
}) => (
  <div className={`py-10 px-4 text-center space-y-2.5 ${className}`}>
    {icon && (
      <div className="w-10 h-10 mx-auto rounded-lg bg-surface-elevated border border-border-subtle flex items-center justify-center text-brand-muted">
        {icon}
      </div>
    )}
    <div className="space-y-1 max-w-md mx-auto">
      <p className="text-sm font-medium text-brand-title">{title}</p>
      {description && <p className="text-xs text-brand-muted">{description}</p>}
    </div>
    {action && <div className="pt-1 flex justify-center">{action}</div>}
  </div>
);
