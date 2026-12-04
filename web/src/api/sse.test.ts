import { afterEach, describe, expect, it, vi } from 'vitest';
import { streamChatCompletion } from './sse';

const encoder = new TextEncoder();

interface FakeReader {
  read: ReturnType<typeof vi.fn>;
  cancel: ReturnType<typeof vi.fn>;
  releaseLock: ReturnType<typeof vi.fn>;
}

function createReader(reads: Array<() => Promise<unknown>>, order?: string[]): FakeReader {
  let call = 0;
  return {
    read: vi.fn(() => {
      const next = reads[Math.min(call, reads.length - 1)];
      call += 1;
      return next();
    }),
    cancel: vi.fn(async () => {
      order?.push('cancel');
    }),
    releaseLock: vi.fn(() => {
      order?.push('release');
    }),
  };
}

function mockFetchWithReader(reader: FakeReader) {
  const response = {
    ok: true,
    status: 200,
    statusText: 'OK',
    headers: new Headers(),
    body: { getReader: () => reader },
  } as unknown as Response;
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
}

const runStream = (signal = new AbortController().signal) =>
  streamChatCompletion(
    '/v1/chat/completions',
    'sk-gw-test',
    { model: 'fast', messages: [] },
    () => {},
    signal
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('streamChatCompletion cleanup', () => {
  it('cancels the reader before releasing the lock on [DONE]', async () => {
    const order: string[] = [];
    const reader = createReader(
      [async () => ({ done: false, value: encoder.encode('data: [DONE]\n\n') })],
      order
    );
    mockFetchWithReader(reader);

    await runStream();

    expect(reader.cancel).toHaveBeenCalledTimes(1);
    expect(reader.releaseLock).toHaveBeenCalledTimes(1);
    expect(order).toEqual(['cancel', 'release']);
  });

  it('cancels the reader when the gateway emits an error event', async () => {
    const reader = createReader([
      async () => ({
        done: false,
        value: encoder.encode('event: error\ndata: {"message":"upstream failed"}\n\n'),
      }),
    ]);
    mockFetchWithReader(reader);

    await expect(runStream()).rejects.toThrow('upstream failed');
    expect(reader.cancel).toHaveBeenCalledTimes(1);
    expect(reader.releaseLock).toHaveBeenCalledTimes(1);
  });

  it('cancels the reader when the request signal aborts mid-stream', async () => {
    const controller = new AbortController();
    const reader = createReader([
      async () => {
        controller.abort();
        throw new DOMException('The operation was aborted.', 'AbortError');
      },
    ]);
    mockFetchWithReader(reader);

    await expect(runStream(controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
    expect(reader.cancel).toHaveBeenCalledTimes(1);
    expect(reader.releaseLock).toHaveBeenCalledTimes(1);
  });

  it('cancels the reader after a normal end of stream', async () => {
    const reader = createReader([async () => ({ done: true, value: undefined })]);
    mockFetchWithReader(reader);

    await runStream();

    expect(reader.cancel).toHaveBeenCalledTimes(1);
    expect(reader.releaseLock).toHaveBeenCalledTimes(1);
  });
});
