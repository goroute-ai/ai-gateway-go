import React, { useState } from 'react';
import { Key, X, Zap } from 'lucide-react';

interface ChatComposerProps {
  virtualKey: string;
  onVirtualKeyChange: (val: string) => void;
  lastIssuedKey: string | null;
  userInput: string;
  onUserInputChange: (val: string) => void;
  isStreaming: boolean;
  onSend: () => void;
  onStop: () => void;
}

export const ChatComposer: React.FC<ChatComposerProps> = ({
  virtualKey,
  onVirtualKeyChange,
  lastIssuedKey,
  userInput,
  onUserInputChange,
  isStreaming,
  onSend,
  onStop,
}) => {
  const [showKeyInput, setShowKeyInput] = useState(false);

  return (
    <div className="p-3 bg-surface-elevated/40 border-t border-border-subtle space-y-2">
      <div className="flex items-center justify-between gap-2 text-xs font-mono">
        <form onSubmit={(e) => e.preventDefault()} className="flex items-center gap-2 flex-1">
          <input
            id="playground-virtual-key-username"
            name="username"
            type="text"
            autoComplete="username"
            value="virtual-key"
            readOnly
            tabIndex={-1}
            aria-hidden="true"
            className="sr-only"
          />
          <Key className="w-3.5 h-3.5 text-brand-muted shrink-0" />
          <input
            id="playground-virtual-key"
            name="virtualKey"
            type={showKeyInput ? 'text' : 'password'}
            autoComplete="new-password"
            aria-label="Virtual key"
            value={virtualKey}
            onChange={(e) => onVirtualKeyChange(e.target.value)}
            placeholder="Virtual Key: paste sk-gw-..."
            className="w-full max-w-sm px-2 py-0.5 text-xs bg-surface-input border border-border-subtle rounded text-brand-body placeholder-brand-muted font-mono focus:outline-none focus:border-accent-primary"
          />
          <button
            type="button"
            onClick={() => setShowKeyInput(!showKeyInput)}
            className="text-[10px] text-brand-muted hover:text-brand-title transition"
          >
            {showKeyInput ? 'Hide' : 'Show'}
          </button>
        </form>

        {lastIssuedKey && virtualKey !== lastIssuedKey && (
          <button
            type="button"
            onClick={() => onVirtualKeyChange(lastIssuedKey)}
            className="text-[10px] text-accent-primary hover:underline font-mono"
          >
            Use session key
          </button>
        )}
      </div>

      <div className="flex gap-2">
        <textarea
          id="playground-chat-message"
          name="chatMessage"
          rows={2}
          aria-label="Chat message"
          value={userInput}
          onChange={(e) => onUserInputChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              onSend();
            }
          }}
          placeholder="Ask anything or test prompt routing... (Enter to send, Shift+Enter for newline)"
          className="flex-1 p-2.5 text-xs bg-surface-input border border-border-subtle rounded text-brand-title placeholder-brand-muted font-mono focus:outline-none focus:border-accent-primary resize-none"
        />

        <div className="flex flex-col gap-1.5 justify-end">
          {isStreaming ? (
            <button
              type="button"
              onClick={onStop}
              className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white font-medium rounded text-xs font-mono transition flex items-center justify-center gap-1.5 h-full"
            >
              <X className="w-3.5 h-3.5" />
              Stop
            </button>
          ) : (
            <button
              type="button"
              onClick={onSend}
              disabled={!userInput.trim() || !virtualKey.trim()}
              className="px-4 py-2 bg-accent-primary hover:bg-accent-dark text-accent-contrast font-medium rounded text-xs font-mono transition-colors flex items-center justify-center gap-1.5 h-full disabled:opacity-40"
            >
              <Zap className="w-3.5 h-3.5" />
              Send
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
