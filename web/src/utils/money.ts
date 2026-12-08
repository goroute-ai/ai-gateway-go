/**
 * Exact integer micro-dollar ($1.00 = 1,000,000 µ$) string parser and formatter.
 * Uses pure integer string arithmetic — never floating-point scaling.
 */

const MAX_SAFE_USD_WHOLE = Math.floor(Number.MAX_SAFE_INTEGER / 1_000_000);

export type MoneyParseResult =
  | { ok: true; micros: number }
  | { ok: false; error: string };

/**
 * Parses a non-negative decimal USD string (up to 6 decimal places) into exact integer micro-dollars.
 */
export function usdStringToMicros(raw: string): MoneyParseResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'Amount is required' };
  }
  if (trimmed.startsWith('-')) {
    return { ok: false, error: 'Amount must be non-negative' };
  }
  const normalized = trimmed.startsWith('+') ? trimmed.slice(1) : trimmed;
  if (!/^\d+(?:\.\d*)?$|^\.\d+$/.test(normalized)) {
    return { ok: false, error: 'Enter a valid decimal USD amount (e.g. 2.50)' };
  }
  const [wholeRaw = '0', fracRaw = ''] = normalized.split('.');
  if (fracRaw.length > 6) {
    return { ok: false, error: 'Maximum precision is 6 decimal places ($0.000001)' };
  }
  const whole = Number(wholeRaw || '0');
  if (!Number.isSafeInteger(whole) || whole > MAX_SAFE_USD_WHOLE) {
    return { ok: false, error: 'Amount exceeds safe micro-dollar range' };
  }
  const fracPadded = fracRaw.padEnd(6, '0');
  const frac = Number(fracPadded);
  const micros = whole * 1_000_000 + frac;
  if (!Number.isSafeInteger(micros)) {
    return { ok: false, error: 'Amount exceeds safe micro-dollar range' };
  }
  return { ok: true, micros };
}

/**
 * Parses an optional USD string: returns undefined if empty/whitespace, exact micros if valid,
 * or throws an Error if non-empty and invalid.
 */
export function parseOptionalUsdToMicros(raw: string): number | undefined {
  if (!raw.trim()) return undefined;
  const res = usdStringToMicros(raw);
  if (!res.ok) throw new Error(res.error);
  return res.micros;
}

/**
 * Formats exact integer micro-dollars into a minimal decimal USD string suitable for form inputs
 * without float rounding artifacts (e.g. 2_500_000 -> "2.5", 1 -> "0.000001", 0 -> "0").
 */
export function microsToUsdString(micros?: number | null): string {
  if (micros === undefined || micros === null || !Number.isFinite(micros)) return '';
  const sign = micros < 0 ? '-' : '';
  const abs = Math.trunc(Math.abs(micros));
  const whole = Math.floor(abs / 1_000_000);
  const frac = String(abs % 1_000_000).padStart(6, '0').replace(/0+$/, '');
  return frac ? `${sign}${whole}.${frac}` : `${sign}${whole}`;
}

/**
 * Formats integer micro-dollars for display (e.g. "$12.50", "$0.0004").
 */
export function formatMicrosAsUSD(micros?: number | null, minDigits = 2, maxDigits = 6): string {
  const safe = micros !== undefined && micros !== null && Number.isFinite(micros) ? Math.trunc(micros) : 0;
  const sign = safe < 0 ? '-' : '';
  const abs = Math.abs(safe);
  const whole = Math.floor(abs / 1_000_000);
  const fracFull = String(abs % 1_000_000).padStart(6, '0');
  const trimmed = fracFull.replace(/0+$/, '');
  const digits = Math.min(maxDigits, Math.max(minDigits, trimmed.length));
  const frac = fracFull.slice(0, digits);
  const wholeFormatted = whole.toLocaleString('en-US');
  return digits > 0 ? `${sign}$${wholeFormatted}.${frac}` : `${sign}$${wholeFormatted}`;
}
