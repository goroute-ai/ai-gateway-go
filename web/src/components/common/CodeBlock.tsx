import React, { useState } from 'react';
import { Copy, Check } from 'lucide-react';

interface CodeBlockProps {
  code: string;
  language?: string;
  className?: string;
}

export const CodeBlock: React.FC<CodeBlockProps> = ({ code, language = 'bash', className = '' }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className={`relative group rounded-lg bg-surface-code border border-border overflow-hidden font-mono text-xs ${className}`}>
      <div className="flex items-center justify-between px-3.5 py-2 bg-surface-elevated/70 border-b border-border text-brand-muted">
        <span className="uppercase text-xs tracking-wider font-semibold text-accent-primary">{language}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="flex items-center gap-1.5 hover:text-brand-title transition-colors py-1 px-2 rounded-md hover:bg-surface-hover"
          title="Copy code"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-accent-primary" />
              <span className="text-xs text-accent-primary font-semibold">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span className="text-xs">Copy</span>
            </>
          )}
        </button>
      </div>
      <pre
        role="region"
        aria-label={`${language} code snippet`}
        tabIndex={0}
        className="p-3.5 overflow-x-auto text-brand-body leading-relaxed whitespace-pre font-mono"
      >
        <code>{code}</code>
      </pre>
    </div>
  );
};
