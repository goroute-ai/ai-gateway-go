import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';

export interface CopyChipProps {
  value: string;
  label?: string;
  truncateAt?: number;
  className?: string;
}

export const CopyChip: React.FC<CopyChipProps> = ({
  value,
  label,
  truncateAt = 18,
  className = '',
}) => {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const display =
    value.length > truncateAt ? `${value.slice(0, truncateAt)}…` : value;

  const handleCopy = () => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).catch(() => {});
    }
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    setCopied(true);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setCopied(false);
    }, 1600);
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={copied ? `Copied ${display}${label ? ` (${label})` : ''}` : `Copy ${display}${label ? ` (${label})` : ''}`}
      title={copied ? 'Copied!' : `Copy ${value}`}
      className={`inline-flex items-center gap-1 font-mono text-xs text-brand-muted hover:text-accent-primary bg-surface-elevated/60 hover:bg-accent-soft border border-border-subtle hover:border-accent-primary/30 rounded px-1.5 py-0.5 transition-colors max-w-full ${className}`}
    >
      <span className="truncate">{display}</span>
      {copied ? (
        <Check className="w-3 h-3 text-status-success shrink-0" aria-hidden="true" />
      ) : (
        <Copy className="w-3 h-3 shrink-0" aria-hidden="true" />
      )}
    </button>
  );
};
