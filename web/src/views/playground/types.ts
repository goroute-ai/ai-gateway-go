import type { ChatStreamChunk, ChatStreamHeaders } from '../../api/sse';

export interface ChatMessage {
  id: string;
  role: 'system' | 'user' | 'assistant';
  content: string;
  reasoning_content?: string;
  tool_calls?: any[];
  timestamp: string;
  latencyMs?: number;
}

export interface RequestMetrics {
  latencyMs: number;
  ttftMs?: number;
  chunkCount: number;
  streamed: boolean;
  usage?: ChatStreamChunk['usage'];
  model: string;
  headers?: ChatStreamHeaders;
}

export type CodeExportLanguage = 'curl' | 'python' | 'ts' | 'go';
