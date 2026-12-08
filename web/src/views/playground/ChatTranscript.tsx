import React, { useState } from 'react';
import { AlertTriangle, Bot, ChevronDown, Clock, Key, User } from 'lucide-react';
import type { ChatMessage } from './types';

interface ChatTranscriptProps {
  messages: ChatMessage[];
  isStreaming: boolean;
  systemPrompt: string;
  onSystemPromptChange: (val: string) => void;
  streamError: string | null;
  onDismissError: () => void;
  virtualKey: string;
  lastIssuedKey: string | null;
  onUseSessionKey: (key: string) => void;
  chatBottomRef: React.RefObject<HTMLDivElement>;
}

export const ChatTranscript: React.FC<ChatTranscriptProps> = ({
  messages,
  isStreaming,
  systemPrompt,
  onSystemPromptChange,
  streamError,
  onDismissError,
  virtualKey,
  lastIssuedKey,
  onUseSessionKey,
  chatBottomRef,
}) => {
  const [isSystemOpen, setIsSystemOpen] = useState(false);

  return (
    <>
      <div className="border-b border-border-subtle bg-canvas/40">
        <button
          onClick={() => setIsSystemOpen(!isSystemOpen)}
          className="w-full px-4 py-2 flex items-center justify-between text-xs font-mono text-brand-muted hover:text-brand-title transition"
        >
          <span className="flex items-center gap-1.5">
            <ChevronDown
              className={`w-3.5 h-3.5 transition-transform ${isSystemOpen ? '' : '-rotate-90'}`}
            />
            System Instructions
          </span>
          <span className="text-[10px] text-brand-muted truncate max-w-[300px]">
            {isSystemOpen ? 'Click to collapse' : systemPrompt.slice(0, 45) + '...'}
          </span>
        </button>
        {isSystemOpen && (
          <div className="px-4 pb-3">
            <textarea
              id="playground-system-prompt"
              name="systemPrompt"
              rows={2}
              aria-label="System instructions"
              value={systemPrompt}
              onChange={(e) => onSystemPromptChange(e.target.value)}
              placeholder="Define role or behavior constraints..."
              className="w-full p-2 text-xs bg-surface-input border border-border-subtle rounded text-brand-body font-mono focus:border-accent-primary resize-y"
            />
          </div>
        )}
      </div>

      {streamError && (
        <div className="mx-4 mt-3 p-3 status-danger border rounded flex items-start justify-between text-xs font-mono">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-status-danger shrink-0 mt-0.5" />
            <div>
              <span className="font-bold">Execution Error: </span>
              {streamError}
            </div>
          </div>
          <button
            type="button"
            aria-label="Dismiss error"
            onClick={onDismissError}
            className="text-status-danger hover:opacity-80 ml-2"
          >
            ×
          </button>
        </div>
      )}

      <div
        className="flex-1 overflow-y-auto p-4 space-y-4"
        role="log"
        aria-label="Conversation messages"
        tabIndex={0}
      >
        {messages.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center text-brand-muted space-y-3">
            <div className="w-12 h-12 rounded-full bg-surface-elevated flex items-center justify-center border border-border-subtle text-accent-primary">
              <Bot className="w-6 h-6" />
            </div>
            <div className="max-w-sm">
              <h2 className="text-sm font-semibold text-brand-title font-mono">
                Interactive Streaming Playground
              </h2>
              <p className="text-xs text-brand-muted mt-1">
                Authenticate using a virtual key, select a model or smart alias, and stream responses in real time.
              </p>
            </div>
            {lastIssuedKey && !virtualKey && (
              <button
                type="button"
                onClick={() => onUseSessionKey(lastIssuedKey)}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-primary/20 hover:bg-accent-primary/30 border border-accent-primary/50 text-accent-primary rounded text-xs font-mono transition"
              >
                <Key className="w-3.5 h-3.5" />
                Use newly issued session key ({lastIssuedKey.slice(0, 14)}...)
              </button>
            )}
          </div>
        ) : (
          messages.map((msg) => (
            <div
              key={msg.id}
              className={`flex gap-3 text-xs font-mono ${
                msg.role === 'user' ? 'justify-end' : 'justify-start'
              }`}
            >
              {msg.role === 'assistant' && (
                <div className="w-7 h-7 rounded-full bg-surface-elevated border border-border-subtle flex items-center justify-center text-accent-primary shrink-0 mt-1">
                  <Bot className="w-4 h-4" />
                </div>
              )}

              <div
                className={`max-w-[85%] rounded-lg p-3 space-y-2 ${
                  msg.role === 'user'
                    ? 'bg-accent-soft border border-accent-primary/30 text-brand-title'
                    : 'bg-surface-elevated border border-border-subtle text-brand-body'
                }`}
              >
                {msg.reasoning_content && (
                  <details className="bg-surface-code border border-border-subtle rounded p-2 text-brand-muted text-[11px] mb-2">
                    <summary className="cursor-pointer text-brand-muted font-semibold hover:text-brand-title">
                      Thinking Process
                    </summary>
                    <div className="mt-1.5 pt-1.5 border-t border-border-subtle whitespace-pre-wrap font-sans text-brand-muted">
                      {msg.reasoning_content}
                    </div>
                  </details>
                )}

                <div className="whitespace-pre-wrap font-sans leading-relaxed text-brand-title">
                  {msg.content ||
                    (isStreaming && msg.id === messages[messages.length - 1]?.id ? (
                      <span className="text-brand-muted italic">Generating response...</span>
                    ) : (
                      ''
                    ))}
                </div>

                {msg.tool_calls && msg.tool_calls.length > 0 && (
                  <div className="pt-2 border-t border-border-subtle space-y-1">
                    <span className="text-[10px] text-accent-primary uppercase font-bold">
                      Tool Invocation Delta:
                    </span>
                    <pre className="text-[10px] bg-surface-code p-1.5 rounded overflow-x-auto text-brand-body">
                      {JSON.stringify(msg.tool_calls, null, 2)}
                    </pre>
                  </div>
                )}

                <div className="flex items-center justify-between text-[10px] text-brand-muted pt-1">
                  <span>{new Date(msg.timestamp).toLocaleTimeString()}</span>
                  {msg.latencyMs && (
                    <span className="flex items-center gap-1">
                      <Clock className="w-2.5 h-2.5" /> {msg.latencyMs}ms
                    </span>
                  )}
                </div>
              </div>

              {msg.role === 'user' && (
                <div className="w-7 h-7 rounded-full bg-surface-elevated border border-border-subtle flex items-center justify-center text-brand-body shrink-0 mt-1">
                  <User className="w-4 h-4" />
                </div>
              )}
            </div>
          ))
        )}
        <div ref={chatBottomRef} />
      </div>
    </>
  );
};
