import React from 'react';
import { formatMicrosAsUSD } from '../utils/money';

export interface ProgressMeterProps {
  spentMicros: number;
  capMicros: number;
  softCapMicros?: number;
  tempBoostMicros?: number;
  label?: string;
  className?: string;
}

function toSafeInt(n?: number): number {
  return typeof n === 'number' && Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : 0;
}

function integerPercent(num: number, den: number): number {
  const bNum = BigInt(num);
  const bDen = BigInt(den);
  return Number((bNum * 100n + bDen / 2n) / bDen);
}

export function computeMeterMetrics(
  spentMicros: number,
  capMicros: number,
  softCapMicros?: number,
  tempBoostMicros?: number
) {
  const safeSpent = toSafeInt(spentMicros);
  const safeCap = toSafeInt(capMicros);
  const safeSoft = toSafeInt(softCapMicros);
  const safeBoost = toSafeInt(tempBoostMicros);
  const effectiveCap = safeCap + safeBoost;
  if (effectiveCap <= 0) {
    return {
      pct: 0,
      actualPct: 0,
      basePct: 100,
      softPct: null as number | null,
      tone: 'accent' as const,
      safeSpent,
      effectiveCap: 0,
    };
  }
  const actualPct = integerPercent(safeSpent, effectiveCap);
  const pct = Math.min(100, actualPct);
  const basePct = safeBoost > 0 ? Math.min(100, integerPercent(safeCap, effectiveCap)) : 100;
  const softPct =
    safeSoft > 0 && safeSoft < effectiveCap
      ? Math.min(100, integerPercent(safeSoft, effectiveCap))
      : null;
  const tone: 'accent' | 'warning' | 'danger' =
    actualPct >= 95 ? 'danger' : actualPct >= 75 ? 'warning' : 'accent';
  return { pct, actualPct, basePct, softPct, tone, safeSpent, effectiveCap };
}

export const ProgressMeter: React.FC<ProgressMeterProps> = ({
  spentMicros,
  capMicros,
  softCapMicros,
  tempBoostMicros,
  label = 'Budget utilization',
  className = '',
}) => {
  const { pct, actualPct, basePct, softPct, tone, safeSpent, effectiveCap } = computeMeterMetrics(
    spentMicros,
    capMicros,
    softCapMicros,
    tempBoostMicros
  );
  if (effectiveCap <= 0) return null;

  const fillCls =
    tone === 'danger'
      ? 'text-status-danger'
      : tone === 'warning'
        ? 'text-status-warning'
        : 'text-accent-primary';

  const summary = `${formatMicrosAsUSD(safeSpent)} of ${formatMicrosAsUSD(effectiveCap)} (${actualPct}%)`;

  return (
    <div
      role="progressbar"
      aria-label={`${label}: ${summary}`}
      aria-valuenow={pct}
      aria-valuemin={0}
      aria-valuemax={100}
      title={summary}
      className={`w-full ${className}`}
    >
      <svg
        viewBox="0 0 100 8"
        preserveAspectRatio="none"
        className="w-full h-2 block rounded-full overflow-hidden bg-surface-elevated"
        aria-hidden="true"
      >
        {tempBoostMicros && tempBoostMicros > 0 && basePct < 100 && (
          <rect
            x={basePct}
            y={0}
            width={100 - basePct}
            height={8}
            className="text-accent-soft"
            fill="currentColor"
          />
        )}
        <rect
          x={0}
          y={0}
          width={pct}
          height={8}
          className={fillCls}
          fill="currentColor"
        />
        {softPct !== null && (
          <line
            x1={softPct}
            y1={0}
            x2={softPct}
            y2={8}
            stroke="currentColor"
            strokeWidth={1.5}
            className="text-status-warning"
          />
        )}
      </svg>
    </div>
  );
};
