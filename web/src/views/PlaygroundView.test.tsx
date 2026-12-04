import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PlaygroundView } from './PlaygroundView';
import { streamChatCompletion, sendChatCompletion } from '../api/sse';
import type { ChatStreamChunk } from '../api/sse';

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    adminKey: '',
    isUnlocked: false,
    sessionVersion: 0,
    activeOrgId: 'org_default',
    lastIssuedKey: null,
  }),
}));

vi.mock('../api/sse', () => ({
  streamChatCompletion: vi.fn(),
  sendChatCompletion: vi.fn(),
}));

const streamMock = vi.mocked(streamChatCompletion);
const sendMock = vi.mocked(sendChatCompletion);

function renderView() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <PlaygroundView />
    </QueryClientProvider>
  );
}

async function startStreaming() {
  const user = userEvent.setup();
  const result = renderView();
  await user.type(screen.getByLabelText('Virtual key'), 'sk-gw-test');
  await user.type(screen.getByLabelText('Chat message'), 'hello');
  await user.click(screen.getByRole('button', { name: /^Send$/ }));
  return result;
}

beforeEach(() => {
  streamMock.mockReset();
  sendMock.mockReset();
});

describe('PlaygroundView streaming', () => {
  it('assembles split and parallel tool-call deltas incrementally', async () => {
    let emit: ((chunk: ChatStreamChunk) => void) | undefined;
    let resolveStream: (() => void) | undefined;
    streamMock.mockImplementation(
      (_endpoint, _key, _payload, onChunk) =>
        new Promise<void>((resolve) => {
          emit = onChunk;
          resolveStream = resolve;
        })
    );

    await startStreaming();
    await waitFor(() => expect(emit).toBeDefined());

    act(() => {
      emit?.({
        tool_calls: [
          { index: 0, id: 'call_0', type: 'function', function: { name: 'get_weather', arguments: '{"city":' } },
        ],
      });
      emit?.({
        tool_calls: [
          { index: 1, id: 'call_1', type: 'function', function: { name: 'get_time', arguments: '{"tz":' } },
        ],
      });
    });
    act(() => {
      emit?.({ tool_calls: [{ index: 1, function: { arguments: '"UTC"}' } }] });
      emit?.({ tool_calls: [{ index: 0, function: { arguments: '"Paris"}' } }] });
    });

    await act(async () => {
      resolveStream?.();
    });

    await waitFor(() => {
      const text = document.body.textContent || '';
      expect(text).toContain('get_weather');
      expect(text).toContain('get_time');
      expect(text).toContain('Paris');
      expect(text).toContain('UTC');
    });
  });

  it('aborts the active stream when the view unmounts', async () => {
    let signal: AbortSignal | undefined;
    let resolveStream: (() => void) | undefined;
    streamMock.mockImplementation(
      (_endpoint, _key, _payload, _onChunk, abortSignal) =>
        new Promise<void>((resolve) => {
          signal = abortSignal;
          resolveStream = resolve;
        })
    );

    const { unmount } = await startStreaming();
    await waitFor(() => expect(signal).toBeDefined());

    unmount();

    expect(signal?.aborted).toBe(true);

    await act(async () => {
      resolveStream?.();
    });
  });
});
