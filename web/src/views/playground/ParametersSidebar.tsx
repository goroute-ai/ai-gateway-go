import React, { useState } from 'react';
import { CARD_CLS } from '../../components/common/Modal';
import { ChevronDown, Settings, Zap } from 'lucide-react';

interface ParametersSidebarProps {
  aliasOptions: string[];
  configuredAliases?: ReadonlySet<string>;
  modelSuggestions: string[];
  selectedModel: string;
  customModelInput: string;
  onSelectAlias: (alias: string) => void;
  onCustomModelChange: (val: string) => void;
  streamMode: boolean;
  onStreamModeChange: (val: boolean) => void;
  temperature: number;
  onTemperatureChange: (val: number) => void;
  maxTokens: number;
  onMaxTokensChange: (val: number) => void;
  topP: number;
  onTopPChange: (val: number) => void;
  cacheMode: 'default' | 'enabled' | 'bypass';
  onCacheModeChange: (val: 'default' | 'enabled' | 'bypass') => void;
  toolExecMode: 'default' | 'client' | 'server';
  onToolExecModeChange: (val: 'default' | 'client' | 'server') => void;
  seedInput: string;
  onSeedInputChange: (val: string) => void;
  similarityOverride: string;
  onSimilarityOverrideChange: (val: string) => void;
  hintRegion: string;
  onHintRegionChange: (val: string) => void;
  hintTags: string;
  onHintTagsChange: (val: string) => void;
  hintSessionId: string;
  onHintSessionIdChange: (val: string) => void;
  hintPriority: string;
  onHintPriorityChange: (val: string) => void;
  hintHedgeMs: string;
  onHintHedgeMsChange: (val: string) => void;
}

const COMPACT_INPUT_CLS =
  'w-full px-2 py-1 text-xs bg-surface-input border border-border-subtle rounded text-brand-body placeholder-brand-muted focus:border-accent-primary';

export const ParametersSidebar: React.FC<ParametersSidebarProps> = ({
  aliasOptions,
  configuredAliases,
  modelSuggestions,
  selectedModel,
  customModelInput,
  onSelectAlias,
  onCustomModelChange,
  streamMode,
  onStreamModeChange,
  temperature,
  onTemperatureChange,
  maxTokens,
  onMaxTokensChange,
  topP,
  onTopPChange,
  cacheMode,
  onCacheModeChange,
  toolExecMode,
  onToolExecModeChange,
  seedInput,
  onSeedInputChange,
  similarityOverride,
  onSimilarityOverrideChange,
  hintRegion,
  onHintRegionChange,
  hintTags,
  onHintTagsChange,
  hintSessionId,
  onHintSessionIdChange,
  hintPriority,
  onHintPriorityChange,
  hintHedgeMs,
  onHintHedgeMsChange,
}) => {
  const [isCacheOpen, setIsCacheOpen] = useState(false);
  const [isHintsOpen, setIsHintsOpen] = useState(false);

  return (
    <div className={`${CARD_CLS} p-4 space-y-4`}>
      <h2 className="text-xs font-mono uppercase tracking-wider text-brand-title flex items-center gap-1.5">
        <Settings className="w-3.5 h-3.5 text-accent-primary" aria-hidden="true" />
        Model &amp; Parameters
      </h2>

      <div className="space-y-1.5">
        <span className="block text-xs text-brand-muted font-mono">Routing Target / Alias:</span>
        <div className="grid grid-cols-2 gap-1.5 max-h-36 overflow-y-auto">
          {aliasOptions.map((alias) => {
            const isReady = configuredAliases?.has(alias) ?? false;
            return (
              <button
                key={alias}
                type="button"
                title={isReady ? `${alias} — configured model group` : `${alias} — built-in preset`}
                onClick={() => onSelectAlias(alias)}
                className={`px-2.5 py-1.5 rounded text-xs font-mono transition text-left flex items-center justify-between gap-1 ${
                  selectedModel === alias && !customModelInput
                    ? 'bg-accent-soft text-accent-primary border border-accent-primary/40 font-bold'
                    : 'bg-surface-elevated text-brand-muted border border-border-subtle hover:text-brand-title'
                }`}
              >
                <span className="flex items-center gap-1.5 min-w-0">
                  <span
                    className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                      isReady ? 'bg-status-success' : 'bg-brand-muted/50'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="truncate">{alias}</span>
                </span>
                {selectedModel === alias && !customModelInput && (
                  <Zap className="w-3 h-3 text-accent-primary shrink-0" aria-hidden="true" />
                )}
              </button>
            );
          })}
        </div>

        <div className="pt-1.5">
          <input
            id="playground-exact-model"
            name="exactModelId"
            type="text"
            list="playground-models-list"
            aria-label="Exact model ID"
            value={customModelInput}
            onChange={(e) => onCustomModelChange(e.target.value)}
            placeholder="Or specify exact model ID..."
            className="w-full px-2.5 py-1 text-xs bg-surface-input border border-border-subtle rounded text-brand-body placeholder-brand-muted font-mono focus:border-accent-primary"
          />
          <datalist id="playground-models-list">
            {modelSuggestions.map((m) => (
              <option key={m} value={m} />
            ))}
          </datalist>
        </div>
      </div>

      <div className="space-y-1.5 pt-2 border-t border-border-subtle text-xs font-mono">
        <span className="block text-xs text-brand-muted">Response Mode:</span>
        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() => onStreamModeChange(true)}
            className={`px-2 py-1.5 rounded text-xs font-mono transition ${
              streamMode
                ? 'bg-accent-soft text-accent-primary border border-accent-primary/40 font-bold'
                : 'bg-surface-elevated text-brand-muted border border-border-subtle hover:text-brand-title'
            }`}
          >
            Stream SSE
          </button>
          <button
            type="button"
            onClick={() => onStreamModeChange(false)}
            className={`px-2 py-1.5 rounded text-xs font-mono transition ${
              !streamMode
                ? 'bg-accent-soft text-accent-primary border border-accent-primary/40 font-bold'
                : 'bg-surface-elevated text-brand-muted border border-border-subtle hover:text-brand-title'
            }`}
          >
            JSON (Cacheable)
          </button>
        </div>
        {streamMode && cacheMode !== 'default' && (
          <p className="text-xs text-status-warning">
            Switch to JSON (Cacheable) to test response cache hits.
          </p>
        )}
      </div>

      <div className="space-y-3 pt-2 border-t border-border-subtle text-xs font-mono">
        {[
          {
            id: 'playground-temperature',
            label: 'Temperature',
            display: temperature.toFixed(2),
            min: 0,
            max: 2,
            step: 0.05,
            value: temperature,
            set: (v: string) => onTemperatureChange(parseFloat(v)),
          },
          {
            id: 'playground-max-tokens',
            label: 'Max Tokens',
            display: String(maxTokens),
            min: 128,
            max: 8192,
            step: 128,
            value: maxTokens,
            set: (v: string) => onMaxTokensChange(parseInt(v, 10)),
          },
          {
            id: 'playground-top-p',
            label: 'Top P',
            display: topP >= 1.0 ? '1.00 (default)' : topP.toFixed(2),
            min: 0,
            max: 1,
            step: 0.05,
            value: topP,
            set: (v: string) => onTopPChange(parseFloat(v)),
          },
        ].map((s) => (
          <div key={s.label} className="space-y-1">
            <div className="flex justify-between text-brand-muted">
              <label htmlFor={s.id}>{s.label}</label>
              <span className="text-brand-title font-bold">{s.display}</span>
            </div>
            <input
              id={s.id}
              name={s.id}
              type="range"
              aria-label={s.label}
              min={s.min}
              max={s.max}
              step={s.step}
              value={s.value}
              onChange={(e) => s.set(e.target.value)}
              className="w-full accent-accent-primary cursor-pointer"
            />
          </div>
        ))}
      </div>

      <div className="pt-2 border-t border-border-subtle text-xs font-mono">
        <button
          type="button"
          onClick={() => setIsCacheOpen(!isCacheOpen)}
          className="w-full flex items-center justify-between text-brand-muted hover:text-brand-title transition py-1"
        >
          <span>Cache Controls</span>
          <ChevronDown
            className={`w-3.5 h-3.5 transition-transform ${isCacheOpen ? '' : '-rotate-90'}`}
          />
        </button>
        {isCacheOpen && (
          <div className="space-y-2 pt-2">
            <div>
              <label htmlFor="playground-cache-mode" className="block text-xs text-brand-muted mb-0.5">Cache Mode</label>
              <select
                id="playground-cache-mode"
                name="cacheMode"
                aria-label="Cache Mode"
                value={cacheMode}
                onChange={(e) =>
                  onCacheModeChange(e.target.value as 'default' | 'enabled' | 'bypass')
                }
                className={COMPACT_INPUT_CLS}
              >
                <option value="default">Default (temp=0 or seed)</option>
                <option value="enabled">Force Enable (X-Gateway-Cache-Control)</option>
                <option value="bypass">Bypass (Cache-Control: no-cache)</option>
              </select>
            </div>
            <div>
              <label htmlFor="playground-tool-exec" className="block text-xs text-brand-muted mb-0.5">MCP Tool Execution</label>
              <select
                id="playground-tool-exec"
                name="toolExecMode"
                aria-label="MCP Tool Execution"
                value={toolExecMode}
                onChange={(e) =>
                  onToolExecModeChange(e.target.value as 'default' | 'client' | 'server')
                }
                className={COMPACT_INPUT_CLS}
              >
                <option value="default">Gateway Default</option>
                <option value="client">Client-Managed (X-Gateway-Tool-Execution: client)</option>
                <option value="server">Server-Side ReAct (X-Gateway-Tool-Execution: server)</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              <div>
                <label htmlFor="playground-seed" className="block text-xs text-brand-muted mb-0.5">Seed</label>
                <input
                  id="playground-seed"
                  name="seed"
                  type="number"
                  aria-label="Seed"
                  value={seedInput}
                  onChange={(e) => onSeedInputChange(e.target.value)}
                  placeholder="e.g. 42"
                  className={COMPACT_INPUT_CLS}
                />
              </div>
              <div>
                <label htmlFor="playground-similarity" className="block text-xs text-brand-muted mb-0.5">Similarity (0-1)</label>
                <input
                  id="playground-similarity"
                  name="similarityOverride"
                  type="number"
                  aria-label="Semantic Similarity"
                  min={0.01}
                  max={1}
                  step={0.01}
                  value={similarityOverride}
                  onChange={(e) => onSimilarityOverrideChange(e.target.value)}
                  placeholder="e.g. 0.90"
                  className={COMPACT_INPUT_CLS}
                />
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="pt-2 border-t border-border-subtle text-xs font-mono">
        <button
          type="button"
          onClick={() => setIsHintsOpen(!isHintsOpen)}
          className="w-full flex items-center justify-between text-brand-muted hover:text-brand-title transition py-1"
        >
          <span>Routing Hints</span>
          <ChevronDown
            className={`w-3.5 h-3.5 transition-transform ${isHintsOpen ? '' : '-rotate-90'}`}
          />
        </button>
        {isHintsOpen && (
          <div className="space-y-2 pt-2">
            <input
              id="playground-hint-region"
              name="hintRegion"
              type="text"
              aria-label="Allowed region"
              value={hintRegion}
              onChange={(e) => onHintRegionChange(e.target.value)}
              placeholder="Allowed region (e.g. us-east-1)"
              className={COMPACT_INPUT_CLS}
            />
            <input
              id="playground-hint-tags"
              name="hintTags"
              type="text"
              aria-label="Routing tags"
              value={hintTags}
              onChange={(e) => onHintTagsChange(e.target.value)}
              placeholder="Tags (comma-sep: tier:fast, eu)"
              className={COMPACT_INPUT_CLS}
            />
            <input
              id="playground-hint-session"
              name="hintSessionId"
              type="text"
              aria-label="Session ID"
              value={hintSessionId}
              onChange={(e) => onHintSessionIdChange(e.target.value)}
              placeholder="Session ID (sticky affinity)"
              className={COMPACT_INPUT_CLS}
            />
            <div className="grid grid-cols-2 gap-1.5">
              <input
                id="playground-hint-priority"
                name="hintPriority"
                type="number"
                aria-label="Priority"
                value={hintPriority}
                onChange={(e) => onHintPriorityChange(e.target.value)}
                placeholder="Priority"
                className={COMPACT_INPUT_CLS}
              />
              <input
                id="playground-hint-hedge"
                name="hintHedgeMs"
                type="number"
                aria-label="Hedge delay milliseconds"
                min={0}
                value={hintHedgeMs}
                onChange={(e) => onHintHedgeMsChange(e.target.value)}
                placeholder="Hedge (ms)"
                className={COMPACT_INPUT_CLS}
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
