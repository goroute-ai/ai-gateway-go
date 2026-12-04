import { describe, expect, it } from 'vitest';
import { mergeToolCallDeltas } from './toolCallAccumulator';

describe('mergeToolCallDeltas', () => {
  it('assembles a tool call split across multiple deltas', () => {
    const first = mergeToolCallDeltas(undefined, [
      { index: 0, id: 'call_1', type: 'function', function: { name: 'get_weather', arguments: '{"city":' } },
    ]);
    expect(first).toEqual([
      {
        index: 0,
        id: 'call_1',
        type: 'function',
        function: { name: 'get_weather', arguments: '{"city":' },
      },
    ]);

    const second = mergeToolCallDeltas(first, [
      { index: 0, function: { arguments: '"Paris"}' } },
    ]);
    expect(second).toEqual([
      {
        index: 0,
        id: 'call_1',
        type: 'function',
        function: { name: 'get_weather', arguments: '{"city":"Paris"}' },
      },
    ]);
  });

  it('assembles interleaved parallel tool calls by index', () => {
    let calls = mergeToolCallDeltas(undefined, [
      { index: 0, id: 'call_0', type: 'function', function: { name: 'get_weather', arguments: '{"city":' } },
    ]);
    calls = mergeToolCallDeltas(calls, [
      { index: 1, id: 'call_1', type: 'function', function: { name: 'get_time', arguments: '{"tz":' } },
    ]);
    calls = mergeToolCallDeltas(calls, [{ index: 1, function: { arguments: '"UTC"}' } }]);
    calls = mergeToolCallDeltas(calls, [{ index: 0, function: { arguments: '"Paris"}' } }]);

    expect(calls).toEqual([
      {
        index: 0,
        id: 'call_0',
        type: 'function',
        function: { name: 'get_weather', arguments: '{"city":"Paris"}' },
      },
      {
        index: 1,
        id: 'call_1',
        type: 'function',
        function: { name: 'get_time', arguments: '{"tz":"UTC"}' },
      },
    ]);
  });

  it('falls back to the delta position when index is absent', () => {
    const merged = mergeToolCallDeltas(undefined, [
      { id: 'call_a', function: { name: 'first', arguments: '{}' } },
      { function: { name: 'second', arguments: '{}' } },
    ]);

    expect(merged?.map((call) => call.index)).toEqual([0, 1]);
    expect(merged?.[1].function.name).toBe('second');
  });

  it('does not overwrite known ids or names with empty delta fields', () => {
    const initial = mergeToolCallDeltas(undefined, [
      { index: 2, id: 'call_2', type: 'function', function: { name: 'lookup', arguments: '{"q":' } },
    ]);
    const merged = mergeToolCallDeltas(initial, [
      { index: 2, id: '', type: '', function: { name: '', arguments: '"x"}' } },
    ]);

    expect(merged).toEqual([
      {
        index: 2,
        id: 'call_2',
        type: 'function',
        function: { name: 'lookup', arguments: '{"q":"x"}' },
      },
    ]);
  });

  it('returns a defensive copy and never mutates the existing list', () => {
    const existing = [
      { index: 0, id: 'call_0', function: { name: 'tool', arguments: '{"a":' } },
    ];
    const merged = mergeToolCallDeltas(existing, [
      { index: 0, function: { arguments: '1}' } },
    ]);

    expect(existing[0].function.arguments).toBe('{"a":');
    expect(merged?.[0].function.arguments).toBe('{"a":1}');
    expect(merged).not.toBe(existing);
    expect(merged?.[0]).not.toBe(existing[0]);
  });

  it('returns undefined when there are no deltas and no existing calls', () => {
    expect(mergeToolCallDeltas(undefined, [])).toBeUndefined();
    expect(mergeToolCallDeltas(null, undefined)).toBeUndefined();
  });
});
