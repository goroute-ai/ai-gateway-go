import { describe, expect, it } from 'vitest';
import type { ChatCompletionResult, ChatStreamChunk } from './sse';
import type { Organization } from '../types';

const streamChunk = {
  content: 'Hel',
  reasoning_content: 'checking',
  tool_calls: [
    {
      index: 0,
      id: 'call_0',
      type: 'function',
      function: { name: 'get_weather', arguments: '{"city":"Paris"}' },
    },
  ],
  finish_reason: null,
  usage: { prompt_tokens: 4, completion_tokens: 1, total_tokens: 5 },
} satisfies ChatStreamChunk;

const completion = {
  content: 'Hello',
  tool_calls: streamChunk.tool_calls,
  headers: {
    requestId: 'req_1',
    provider: 'openai',
    model: 'gpt-4o',
    costMicros: 120,
  },
} satisfies ChatCompletionResult;

const organization = {
  id: 'org_1',
  name: 'Example Org',
  is_active: true,
  max_budget_micros: 500_000_000,
  self_serve_budget_policy: 'ceiling',
} satisfies Organization;

describe('OpenAPI response fixtures', () => {
  it('models OpenAI-compatible streamed tool-call deltas', () => {
    expect(streamChunk.tool_calls?.[0].index).toBe(0);
    expect(streamChunk.tool_calls?.[0].function?.arguments).toBe('{"city":"Paris"}');
    expect(streamChunk.usage?.total_tokens).toBe(5);
  });

  it('models non-streaming completion telemetry headers', () => {
    expect(completion.headers.costMicros).toBe(120);
    expect(completion.tool_calls?.[0].id).toBe('call_0');
  });

  it('retains tri-state and budget fields on organization fixtures', () => {
    expect(organization.is_active).toBe(true);
    expect(organization.max_budget_micros).toBe(500_000_000);
  });
});
