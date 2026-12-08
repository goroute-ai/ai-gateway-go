import React, { useState, useRef, useEffect, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useAuth } from '../context/AuthContext';
import { adminApi } from '../api/admin';
import { isPlatformAdminForbidden } from '../components/common/ErrorAlert';
import {
  streamChatCompletion,
  sendChatCompletion,
  ChatStreamChunk,
  ChatStreamHeaders,
} from '../api/sse';
import { mergeToolCallDeltas } from '../utils/toolCallAccumulator';
import type { GoRouteExtensions } from '../types';
import { Badge } from '../components/common/Badge';
import { Copy, Trash2, Zap } from 'lucide-react';
import type { ChatMessage, RequestMetrics } from './playground/types';
import { ChatTranscript } from './playground/ChatTranscript';
import { ChatComposer } from './playground/ChatComposer';
import { ParametersSidebar } from './playground/ParametersSidebar';
import { TelemetryBar } from './playground/TelemetryBar';
import { CodeExportModal } from './playground/CodeExportModal';

const generateId = (): string => {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
};

export const PlaygroundView: React.FC<{ onInspectInFinOps?: (id: string) => void }> = ({
  onInspectInFinOps,
}) => {
  const { adminKey, isUnlocked, sessionVersion, activeOrgId, lastIssuedKey } = useAuth();

  const [virtualKey, setVirtualKey] = useState<string>('');
  const [selectedModel, setSelectedModel] = useState<string>('fast');
  const [customModelInput, setCustomModelInput] = useState<string>('');
  const [systemPrompt, setSystemPrompt] = useState<string>(
    'You are a helpful, precise AI assistant routed through GoRoute AI Gateway.'
  );

  const [streamMode, setStreamMode] = useState<boolean>(true);
  const [temperature, setTemperature] = useState<number>(0.7);
  const [maxTokens, setMaxTokens] = useState<number>(2048);
  const [topP, setTopP] = useState<number>(1.0);

  const [cacheMode, setCacheMode] = useState<'default' | 'enabled' | 'bypass'>('default');
  const [toolExecMode, setToolExecMode] = useState<'default' | 'client' | 'server'>('default');
  const [seedInput, setSeedInput] = useState<string>('');
  const [similarityOverride, setSimilarityOverride] = useState<string>('');

  const [hintRegion, setHintRegion] = useState<string>('');
  const [hintTags, setHintTags] = useState<string>('');
  const [hintSessionId, setHintSessionId] = useState<string>('');
  const [hintPriority, setHintPriority] = useState<string>('');
  const [hintHedgeMs, setHintHedgeMs] = useState<string>('');

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [userInput, setUserInput] = useState<string>('');
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [lastRequestMetrics, setLastRequestMetrics] = useState<RequestMetrics | null>(null);

  const [showExportModal, setShowExportModal] = useState<boolean>(false);
  const [copiedSnippet, setCopiedSnippet] = useState<boolean>(false);

  const abortControllerRef = useRef<AbortController | null>(null);
  const chatBottomRef = useRef<HTMLDivElement | null>(null);
  const scrollFrameRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const { data: modelGroupsData } = useQuery({
    queryKey: ['admin', 'model-groups', sessionVersion, activeOrgId],
    queryFn: () => adminApi.listModelGroups(adminKey, activeOrgId),
    enabled: isUnlocked,
  });

  const { data: catalogueData } = useQuery({
    queryKey: ['admin', 'catalogue', sessionVersion],
    queryFn: async () => {
      try {
        return await adminApi.listCatalogue(adminKey);
      } catch (err) {
        if (isPlatformAdminForbidden(err)) return { data: [] };
        throw err;
      }
    },
    enabled: isUnlocked,
    retry: (count, err) => !isPlatformAdminForbidden(err) && count < 2,
  });

  const configuredAliases = useMemo(
    () => new Set((modelGroupsData?.data || []).map((g) => g.alias).filter(Boolean)),
    [modelGroupsData]
  );

  const aliasOptions = useMemo(() => {
    const base = [
      'fast',
      'reasoning',
      'coding',
      'auto',
      'router/semantic',
      'router/quality',
      'router/adaptive',
    ];
    const dynamic = (modelGroupsData?.data || []).map((g) => g.alias).filter(Boolean);
    return Array.from(new Set([...base, ...dynamic]));
  }, [modelGroupsData]);

  const modelSuggestions = useMemo(() => {
    const catIds = (catalogueData?.data || []).map((m) => m.id).filter(Boolean);
    return Array.from(new Set([...aliasOptions, ...catIds])).slice(0, 120);
  }, [aliasOptions, catalogueData]);

  useEffect(() => {
    if (lastIssuedKey && !virtualKey) {
      setVirtualKey(lastIssuedKey);
    }
  }, [lastIssuedKey]);

  useEffect(() => {
    if (scrollFrameRef.current !== null) {
      cancelAnimationFrame(scrollFrameRef.current);
    }
    scrollFrameRef.current = requestAnimationFrame(() => {
      scrollFrameRef.current = null;
      chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    });
    return () => {
      if (scrollFrameRef.current !== null) {
        cancelAnimationFrame(scrollFrameRef.current);
        scrollFrameRef.current = null;
      }
    };
  }, [messages, isStreaming]);

  useEffect(
    () => () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
      if (scrollFrameRef.current !== null) {
        cancelAnimationFrame(scrollFrameRef.current);
        scrollFrameRef.current = null;
      }
      if (copiedTimerRef.current !== null) {
        clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = null;
      }
    },
    []
  );

  const activeModel = customModelInput.trim() || selectedModel;

  const buildExtensions = (): GoRouteExtensions | undefined => {
    const ext: GoRouteExtensions = {};
    const tags = hintTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    if (tags.length > 0) ext.tags = tags;
    if (hintRegion.trim()) ext.allowed_region = hintRegion.trim();
    if (hintSessionId.trim()) ext.session_id = hintSessionId.trim();
    const prio = parseInt(hintPriority, 10);
    if (hintPriority.trim() && !isNaN(prio)) ext.priority = prio;
    const hedge = parseInt(hintHedgeMs, 10);
    if (hintHedgeMs.trim() && !isNaN(hedge) && hedge > 0) ext.hedge_after_ms = hedge;
    return Object.keys(ext).length > 0 ? ext : undefined;
  };

  const buildCacheHeaders = (): Record<string, string> => {
    const hdrs: Record<string, string> = {};
    if (cacheMode === 'enabled') hdrs['X-Gateway-Cache-Control'] = 'enabled';
    else if (cacheMode === 'bypass') hdrs['Cache-Control'] = 'no-cache';
    if (toolExecMode !== 'default') hdrs['X-Gateway-Tool-Execution'] = toolExecMode;
    const sim = parseFloat(similarityOverride.trim());
    if (similarityOverride.trim() !== '' && !isNaN(sim) && sim > 0 && sim <= 1) {
      hdrs['X-Gateway-Cache-Similarity'] = similarityOverride.trim();
    }
    return hdrs;
  };

  const parsedSeed = (): number | undefined => {
    const trimmed = seedInput.trim();
    if (!trimmed) return undefined;
    const n = parseInt(trimmed, 10);
    return Number.isInteger(n) ? n : undefined;
  };

  const handleSendMessage = async () => {
    if (!userInput.trim() || isStreaming) return;
    if (!virtualKey.trim()) {
      setStreamError('A valid Virtual Key (sk-gw-...) is required to send inference requests.');
      return;
    }

    setStreamError(null);
    const userMsg: ChatMessage = {
      id: generateId(),
      role: 'user',
      content: userInput.trim(),
      timestamp: new Date().toISOString(),
    };

    const newMessages = [...messages, userMsg];
    setMessages(newMessages);
    setUserInput('');

    const assistantMsgId = generateId();
    const assistantMsg: ChatMessage = {
      id: assistantMsgId,
      role: 'assistant',
      content: '',
      timestamp: new Date().toISOString(),
    };
    setMessages([...newMessages, assistantMsg]);
    setIsStreaming(true);

    const controller = new AbortController();
    abortControllerRef.current = controller;

    const startTime = performance.now();
    let firstTokenTime: number | undefined;
    let chunksReceived = 0;
    let capturedHeaders: ChatStreamHeaders | undefined;

    const apiMessages: Array<{ role: string; content: string }> = [];
    if (systemPrompt.trim()) {
      apiMessages.push({ role: 'system', content: systemPrompt.trim() });
    }
    for (const m of newMessages) {
      apiMessages.push({ role: m.role, content: m.content });
    }

    const ext = buildExtensions();
    const seed = parsedSeed();
    const extraHeaders = buildCacheHeaders();
    const payload: Record<string, any> = {
      model: activeModel,
      messages: apiMessages,
      temperature,
      max_tokens: maxTokens,
      ...(topP < 1.0 ? { top_p: topP } : {}),
      stream: streamMode,
      ...(seed !== undefined ? { seed } : {}),
      ...(ext ? { goroute_extensions: ext } : {}),
    };

    try {
      let responseUsage: ChatStreamChunk['usage'] | undefined;
      if (streamMode) {
        await streamChatCompletion(
          '/v1/chat/completions',
          virtualKey.trim(),
          payload,
          (chunk: ChatStreamChunk) => {
            chunksReceived++;
            if (chunk.usage) responseUsage = chunk.usage;
            if (firstTokenTime === undefined && (chunk.content || chunk.reasoning_content)) {
              firstTokenTime = performance.now() - startTime;
            }

            setMessages((prev) => {
              const index = prev.findIndex((msg) => msg.id === assistantMsgId);
              if (index === -1) return prev;
              const msg = prev[index];

              let updatedContent = msg.content;
              if (chunk.content) {
                updatedContent += chunk.content;
              }

              let updatedReasoning = msg.reasoning_content;
              if (chunk.reasoning_content) {
                updatedReasoning = (updatedReasoning || '') + chunk.reasoning_content;
              }

              const updatedToolCalls = chunk.tool_calls
                ? mergeToolCallDeltas(msg.tool_calls, chunk.tool_calls)
                : msg.tool_calls;

              const next = [...prev];
              next[index] = {
                ...msg,
                content: updatedContent,
                reasoning_content: updatedReasoning,
                tool_calls: updatedToolCalls,
              };
              return next;
            });
          },
          controller.signal,
          (headers) => {
            capturedHeaders = headers;
          },
          extraHeaders
        );
      } else {
        const res = await sendChatCompletion(
          '/v1/chat/completions',
          virtualKey.trim(),
          payload,
          controller.signal,
          extraHeaders
        );
        capturedHeaders = res.headers;
        responseUsage = res.usage;
        setMessages((prev) =>
          prev.map((msg) =>
            msg.id === assistantMsgId
              ? {
                  ...msg,
                  content: res.content,
                  reasoning_content: res.reasoning_content,
                  tool_calls: res.tool_calls,
                }
              : msg
          )
        );
      }

      const totalLatency = performance.now() - startTime;
      setLastRequestMetrics({
        latencyMs: Math.round(totalLatency),
        ttftMs: firstTokenTime ? Math.round(firstTokenTime) : undefined,
        chunkCount: chunksReceived,
        streamed: streamMode,
        usage: responseUsage,
        model: activeModel,
        headers: capturedHeaders,
      });

      setMessages((prev) =>
        prev.map((msg) =>
          msg.id === assistantMsgId ? { ...msg, latencyMs: Math.round(totalLatency) } : msg
        )
      );
    } catch (err: any) {
      setMessages((prev) =>
        prev.filter(
          (m) =>
            m.id !== assistantMsgId ||
            Boolean(m.content || m.reasoning_content || m.tool_calls?.length)
        )
      );
      if (err.name === 'AbortError') {
        setStreamError('Request cancelled by user.');
      } else {
        setStreamError(err.message || 'Stream connection error');
      }
    } finally {
      setIsStreaming(false);
      abortControllerRef.current = null;
    }
  };

  const handleStopStreaming = () => {
    abortControllerRef.current?.abort();
  };

  const handleClearChat = () => {
    if (isStreaming) handleStopStreaming();
    setMessages([]);
    setStreamError(null);
    setLastRequestMetrics(null);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedSnippet(true);
    if (copiedTimerRef.current !== null) clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = setTimeout(() => {
      copiedTimerRef.current = null;
      setCopiedSnippet(false);
    }, 2000);
  };

  return (
    <div className="flex flex-col lg:flex-row gap-4 h-[calc(100vh-140px)] min-h-[600px]">
      <div className="flex-1 flex flex-col bg-surface-base border border-border-subtle rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 bg-surface-elevated/40 border-b border-border-subtle flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-accent-primary" aria-hidden="true" />
            <h1 className="text-xs font-semibold text-brand-title">Chat Playground</h1>
            <Badge variant="primary">{activeModel}</Badge>
            {isStreaming && (
              <span className="flex items-center gap-1.5 text-xs text-accent-primary font-mono motion-safe:animate-pulse">
                <span className="w-1.5 h-1.5 rounded-full bg-accent-primary" />
                Streaming...
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setShowExportModal(true)}
              className="flex items-center gap-1 px-2.5 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
              title="Export as Code"
            >
              <Copy className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Export Code</span>
            </button>
            <button
              onClick={handleClearChat}
              disabled={messages.length === 0}
              className="flex items-center gap-1 px-2.5 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-status-danger rounded text-xs font-mono transition-colors disabled:opacity-40"
              title="Clear Conversation"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Clear</span>
            </button>
          </div>
        </div>

        <ChatTranscript
          messages={messages}
          isStreaming={isStreaming}
          systemPrompt={systemPrompt}
          onSystemPromptChange={setSystemPrompt}
          streamError={streamError}
          onDismissError={() => setStreamError(null)}
          virtualKey={virtualKey}
          lastIssuedKey={lastIssuedKey}
          onUseSessionKey={setVirtualKey}
          chatBottomRef={chatBottomRef}
        />

        <ChatComposer
          virtualKey={virtualKey}
          onVirtualKeyChange={setVirtualKey}
          lastIssuedKey={lastIssuedKey}
          userInput={userInput}
          onUserInputChange={setUserInput}
          isStreaming={isStreaming}
          onSend={handleSendMessage}
          onStop={handleStopStreaming}
        />
      </div>

      <div className="w-full lg:w-80 flex flex-col gap-4">
        <ParametersSidebar
          aliasOptions={aliasOptions}
          configuredAliases={configuredAliases}
          modelSuggestions={modelSuggestions}
          selectedModel={selectedModel}
          customModelInput={customModelInput}
          onSelectAlias={(alias) => {
            setSelectedModel(alias);
            setCustomModelInput('');
          }}
          onCustomModelChange={setCustomModelInput}
          streamMode={streamMode}
          onStreamModeChange={setStreamMode}
          temperature={temperature}
          onTemperatureChange={setTemperature}
          maxTokens={maxTokens}
          onMaxTokensChange={setMaxTokens}
          topP={topP}
          onTopPChange={setTopP}
          cacheMode={cacheMode}
          onCacheModeChange={setCacheMode}
          toolExecMode={toolExecMode}
          onToolExecModeChange={setToolExecMode}
          seedInput={seedInput}
          onSeedInputChange={setSeedInput}
          similarityOverride={similarityOverride}
          onSimilarityOverrideChange={setSimilarityOverride}
          hintRegion={hintRegion}
          onHintRegionChange={setHintRegion}
          hintTags={hintTags}
          onHintTagsChange={setHintTags}
          hintSessionId={hintSessionId}
          onHintSessionIdChange={setHintSessionId}
          hintPriority={hintPriority}
          onHintPriorityChange={setHintPriority}
          hintHedgeMs={hintHedgeMs}
          onHintHedgeMsChange={setHintHedgeMs}
        />

        <TelemetryBar
          metrics={lastRequestMetrics}
          onCopy={copyToClipboard}
          onInspectInFinOps={onInspectInFinOps}
        />
      </div>

      <CodeExportModal
        isOpen={showExportModal}
        onClose={() => setShowExportModal(false)}
        virtualKey={virtualKey}
        activeModel={activeModel}
        systemPrompt={systemPrompt}
        messages={messages}
        temperature={temperature}
        maxTokens={maxTokens}
        topP={topP}
        streamMode={streamMode}
        seed={parsedSeed()}
        extensions={buildExtensions()}
        cacheHeaders={buildCacheHeaders()}
        copiedSnippet={copiedSnippet}
        onCopy={copyToClipboard}
      />
    </div>
  );
};
