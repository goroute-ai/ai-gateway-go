import React from 'react';

export interface RangeBarProps {
  title: string;
  unit?: string;
  p50: number;
  p95: number;
  p99: number;
  avg?: number;
  maxScale?: number;
}

function safeNonNeg(n: number): number {
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export const RangeBar: React.FC<RangeBarProps> = ({
  title,
  unit = 'ms',
  p50,
  p95,
  p99,
  avg,
  maxScale,
}) => {
  const v50 = safeNonNeg(p50);
  const v95 = Math.max(v50, safeNonNeg(p95));
  const v99 = Math.max(v95, safeNonNeg(p99));
  const vAvg = avg !== undefined ? safeNonNeg(avg) : undefined;
  const ceiling = Math.max(
    maxScale !== undefined && Number.isFinite(maxScale) && maxScale > 0 ? maxScale : v99,
    1
  );

  const x = (val: number) => Math.min(98, Math.max(2, (val / ceiling) * 96 + 2));
  const x50 = x(v50);
  const x95 = x(v95);
  const x99 = x(v99);
  const hasData = v50 > 0 || v95 > 0 || v99 > 0;

  const summary = hasData
    ? `${title}: P50 ${v50.toFixed(0)} ${unit}, P95 ${v95.toFixed(0)} ${unit}, P99 ${v99.toFixed(0)} ${unit}`
    : `${title}: no latency samples recorded`;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-medium text-brand-title">{title}</span>
        <span className="font-mono tabular-nums text-brand-muted">
          {hasData
            ? `P50 ${v50.toFixed(0)} · P95 ${v95.toFixed(0)} · P99 ${v99.toFixed(0)} ${unit}`
            : `0 ${unit}`}
        </span>
      </div>

      <svg
        viewBox="0 0 100 18"
        preserveAspectRatio="none"
        role="img"
        aria-label={summary}
        className="w-full h-4 block"
      >
        <rect x={2} y={7} width={96} height={4} rx={2} className="text-surface-elevated" fill="currentColor" />
        {hasData && (
          <>
            <line
              x1={x50}
              y1={9}
              x2={x99}
              y2={9}
              stroke="currentColor"
              strokeWidth={2}
              className="text-chart-2"
            />
            <rect
              x={x50}
              y={5}
              width={Math.max(1.5, x95 - x50)}
              height={8}
              rx={1.5}
              className="text-chart-1"
              fill="currentColor"
            />
            <rect x={x50 - 0.8} y={3} width={1.6} height={12} rx={0.6} className="text-accent-primary" fill="currentColor" />
            <rect x={x95 - 0.8} y={3} width={1.6} height={12} rx={0.6} className="text-status-warning" fill="currentColor" />
            <rect x={x99 - 0.8} y={3} width={1.6} height={12} rx={0.6} className="text-status-danger" fill="currentColor" />
          </>
        )}
      </svg>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-brand-muted">
        <div className="flex flex-wrap items-center gap-3">
          {vAvg !== undefined && <span>Avg {vAvg.toFixed(0)} {unit}</span>}
          <span className="text-accent-primary">P50 {v50.toFixed(0)}</span>
          <span className="text-status-warning">P95 {v95.toFixed(0)}</span>
          <span className="text-status-danger">P99 {v99.toFixed(0)}</span>
        </div>
        <span>Scale 0–{ceiling.toFixed(0)} {unit}</span>
      </div>

      <table className="sr-only">
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">Percentile</th>
            <th scope="col">Value ({unit})</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>P50</td><td>{v50.toFixed(0)}</td></tr>
          <tr><td>P95</td><td>{v95.toFixed(0)}</td></tr>
          <tr><td>P99</td><td>{v99.toFixed(0)}</td></tr>
        </tbody>
      </table>
    </div>
  );
};
