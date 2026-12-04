export interface ToolCallDelta {
  index?: number;
  id?: string;
  type?: string;
  function?: {
    name?: string;
    arguments?: string;
  };
}

export interface AccumulatedToolCall {
  index: number;
  id?: string;
  type?: string;
  function: {
    name?: string;
    arguments: string;
  };
}

const normaliseDeltas = (deltas?: ToolCallDelta[] | null): ToolCallDelta[] =>
  Array.isArray(deltas) ? deltas.filter(Boolean) : [];

const normaliseExisting = (
  existing?: AccumulatedToolCall[] | null
): AccumulatedToolCall[] => {
  if (!Array.isArray(existing)) return [];
  return existing
    .filter((call) => call && Number.isInteger(call.index))
    .map((call) => ({
      index: call.index,
      ...(call.id ? { id: call.id } : {}),
      ...(call.type ? { type: call.type } : {}),
      function: {
        ...(call.function?.name ? { name: call.function.name } : {}),
        arguments: call.function?.arguments ?? '',
      },
    }))
    .sort((a, b) => a.index - b.index);
};

/**
 * Merge incremental OpenAI-format tool-call deltas into an accumulated list.
 *
 * Deltas are keyed by `index` so interleaved parallel tool calls are assembled
 * deterministically. When `index` is missing the position in the current delta
 * batch is used as a safe fallback. `id`, `type`, and `function.name` are only
 * overwritten when the delta supplies a non-empty value, while
 * `function.arguments` fragments are concatenated in arrival order.
 *
 * The input array is never mutated.
 */
export function mergeToolCallDeltas(
  existing: AccumulatedToolCall[] | null | undefined,
  deltas: ToolCallDelta[] | null | undefined
): AccumulatedToolCall[] | undefined {
  const incoming = normaliseDeltas(deltas);
  if (incoming.length === 0) {
    return existing ? normaliseExisting(existing) : undefined;
  }

  const byIndex = new Map<number, AccumulatedToolCall>();
  for (const call of normaliseExisting(existing)) {
    byIndex.set(call.index, call);
  }

  incoming.forEach((delta, position) => {
    const index = Number.isInteger(delta.index) ? (delta.index as number) : position;
    const previous = byIndex.get(index);
    const next: AccumulatedToolCall = previous
      ? { ...previous, function: { ...previous.function } }
      : { index, function: { arguments: '' } };

    if (delta.id) next.id = delta.id;
    if (delta.type) next.type = delta.type;
    if (delta.function?.name) {
      next.function.name = delta.function.name;
    }
    if (delta.function?.arguments) {
      next.function.arguments += delta.function.arguments;
    }

    byIndex.set(index, next);
  });

  return Array.from(byIndex.values()).sort((a, b) => a.index - b.index);
}
