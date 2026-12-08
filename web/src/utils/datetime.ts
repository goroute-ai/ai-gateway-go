/**
 * Timezone-safe helpers for HTML <input type="datetime-local"> values.
 * Converts between ISO-8601 UTC strings and local wall-clock "YYYY-MM-DDTHH:mm" strings
 * without shifting by the browser's UTC offset.
 */

const pad2 = (n: number): string => String(n).padStart(2, '0');

export function toLocalDatetimeInput(iso?: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

export function fromLocalDatetimeInput(localValue?: string | null): string | undefined {
  const trimmed = (localValue || '').trim();
  if (!trimmed) return undefined;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(trimmed);
  if (!m) {
    const fallback = new Date(trimmed);
    return Number.isNaN(fallback.getTime()) ? undefined : fallback.toISOString();
  }
  const d = new Date(
    Number(m[1]),
    Number(m[2]) - 1,
    Number(m[3]),
    Number(m[4]),
    Number(m[5]),
    m[6] ? Number(m[6]) : 0,
    0
  );
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}
