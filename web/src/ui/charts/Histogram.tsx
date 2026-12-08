import React from 'react';

export interface HistogramProps {
  title: string;
  buckets: ReadonlyArray<number>;
  boundsMs: ReadonlyArray<number>;
  unit?: string;
  cumulative?: boolean;
}

export function normalizeHistogramCounts(
  buckets: ReadonlyArray<number>,
  cumulative = false
): number[] {
  const raw = buckets.map((n) => (Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0));
  if (!cumulative) return raw;
  return raw.map((val, i) => (i === 0 ? val : Math.max(0, val - raw[i - 1])));
}

export const Histogram: React.FC<HistogramProps> = ({
  title,
  buckets,
  boundsMs,
  unit = 'ms',
  cumulative = false,
}) => {
  const labels = buckets.map((_, i) =>
    i < boundsMs.length ? `≤${boundsMs[i]}${unit}` : `>${boundsMs[boundsMs.length - 1] ?? 0}${unit}`
  );
  const counts = normalizeHistogramCounts(buckets, cumulative);
  const maxCount = counts.reduce((m, c) => Math.max(m, c), 0);
  const total = counts.reduce((s, c) => s + c, 0);

  if (counts.length === 0 || total === 0) {
    return <div className="text-xs text-brand-muted">No latency histogram samples recorded.</div>;
  }

  const slotWidth = 100 / counts.length;
  const barWidth = Math.max(2, slotWidth * 0.68);
  const summary = `${title}: ${total.toLocaleString()} samples across ${counts.length} buckets (${labels
    .map((l, i) => `${l}: ${counts[i]}`)
    .join(', ')})`;

  return (
    <div className="space-y-1.5">
      <svg
        viewBox="0 0 100 32"
        preserveAspectRatio="none"
        role="img"
        aria-label={summary}
        className="w-full h-12 block"
      >
        {counts.map((c, i) => {
          const h = maxCount > 0 ? (c / maxCount) * 28 : 0;
          const barH = c > 0 ? Math.max(1.5, h) : 0;
          const x = i * slotWidth + (slotWidth - barWidth) / 2;
          return (
            <rect
              key={`${i}-${labels[i]}`}
              x={x}
              y={30 - barH}
              width={barWidth}
              height={barH}
              rx={1}
              className="text-chart-1"
              fill="currentColor"
            />
          );
        })}
      </svg>

      <div className="flex items-center justify-between gap-1 text-xs font-mono tabular-nums text-brand-muted">
        <span>{labels[0]}</span>
        <span>{labels[Math.floor(labels.length / 2)]}</span>
        <span>{labels[labels.length - 1]}</span>
      </div>

      <table className="sr-only">
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">Bucket</th>
            <th scope="col">Count</th>
          </tr>
        </thead>
        <tbody>
          {counts.map((c, i) => (
            <tr key={`${i}-${labels[i]}`}>
              <td>{labels[i]}</td>
              <td>{c}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
