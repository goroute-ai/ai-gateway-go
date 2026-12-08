import { describe, expect, it } from 'vitest';
import { fromLocalDatetimeInput, toLocalDatetimeInput } from './datetime';

describe('datetime-local timezone-safe helpers', () => {
  it('round-trips ISO strings without UTC offset drift', () => {
    const original = '2026-07-15T14:30:00.000Z';
    const localInput = toLocalDatetimeInput(original);
    expect(localInput).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
    expect(fromLocalDatetimeInput(localInput)).toBe(original);
  });

  it('handles empty and invalid inputs safely', () => {
    expect(toLocalDatetimeInput('')).toBe('');
    expect(toLocalDatetimeInput(undefined)).toBe('');
    expect(toLocalDatetimeInput('not-a-date')).toBe('');
    expect(fromLocalDatetimeInput('')).toBeUndefined();
    expect(fromLocalDatetimeInput('   ')).toBeUndefined();
    expect(fromLocalDatetimeInput('not-a-date')).toBeUndefined();
  });
});
