import { describe, expect, it } from 'vitest';
import { formatMicrosAsUSD, microsToUsdString, parseOptionalUsdToMicros, usdStringToMicros } from './money';

describe('money utilities (exact integer micro-dollar math)', () => {
  it('parses valid USD strings with up to 6 decimal places', () => {
    expect(usdStringToMicros('0')).toEqual({ ok: true, micros: 0 });
    expect(usdStringToMicros('0.00')).toEqual({ ok: true, micros: 0 });
    expect(usdStringToMicros('2.5')).toEqual({ ok: true, micros: 2_500_000 });
    expect(usdStringToMicros('0.000001')).toEqual({ ok: true, micros: 1 });
    expect(usdStringToMicros('.25')).toEqual({ ok: true, micros: 250_000 });
    expect(usdStringToMicros('19.99')).toEqual({ ok: true, micros: 19_990_000 });
    // Classic float trap: 0.1 + 0.2 / 19.99 * 1e6 / 1.005
    expect(usdStringToMicros('1.005')).toEqual({ ok: true, micros: 1_005_000 });
    expect(usdStringToMicros('1000000.123456')).toEqual({ ok: true, micros: 1_000_000_123_456 });
  });

  it('rejects negatives, >6 decimals, scientific notation, empty, and overflow', () => {
    expect(usdStringToMicros('').ok).toBe(false);
    expect(usdStringToMicros('-1').ok).toBe(false);
    expect(usdStringToMicros('0.0000001').ok).toBe(false);
    expect(usdStringToMicros('1e5').ok).toBe(false);
    expect(usdStringToMicros('abc').ok).toBe(false);
    expect(usdStringToMicros('9999999999999999').ok).toBe(false);
  });

  it('round-trips micros to USD input string cleanly', () => {
    for (const micros of [0, 1, 10, 250_000, 1_005_000, 2_500_000, 19_990_000, 123_456_789]) {
      const str = microsToUsdString(micros);
      expect(usdStringToMicros(str)).toEqual({ ok: true, micros });
    }
    expect(microsToUsdString(undefined)).toBe('');
  });

  it('handles optional parsing and display formatting', () => {
    expect(parseOptionalUsdToMicros('   ')).toBeUndefined();
    expect(parseOptionalUsdToMicros('2.50')).toBe(2_500_000);
    expect(() => parseOptionalUsdToMicros('0.1234567')).toThrow();
    expect(formatMicrosAsUSD(0)).toBe('$0.00');
    expect(formatMicrosAsUSD(2_500_000)).toBe('$2.50');
    expect(formatMicrosAsUSD(150)).toBe('$0.00015');
    expect(formatMicrosAsUSD(1_234_567_890, 2, 2)).toBe('$1,234.56');
  });
});
