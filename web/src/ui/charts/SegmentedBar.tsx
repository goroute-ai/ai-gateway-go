import React from 'react';

export interface SegmentItem {
  key: string;
  label: string;
  value: number;
  colorClass: string;
  formattedValue?: string;
}

export interface SegmentedBarProps {
  title: string;
  segments: ReadonlyArray<SegmentItem>;
  emptyText?: string;
  showLegend?: boolean;
  compact?: boolean;
}

export function computeSegmentLayout(segments: ReadonlyArray<SegmentItem>) {
  const clean = segments.map((s) => ({
    ...s,
    value: Number.isFinite(s.value) && s.value > 0 ? s.value : 0,
  }));
  const total = clean.reduce((sum, s) => sum + s.value, 0);
  if (total <= 0) {
    return { total: 0, rects: [] as Array<SegmentItem & { x: number; width: number; pct: number }> };
  }
  let cursor = 0;
  const rects = clean
    .filter((s) => s.value > 0)
    .map((s) => {
      const pct = (s.value / total) * 100;
      const x = cursor;
      cursor += pct;
      return { ...s, x, width: pct, pct };
    });
  return { total, rects };
}

export const SegmentedBar: React.FC<SegmentedBarProps> = ({
  title,
  segments,
  emptyText = 'No data recorded',
  showLegend = true,
  compact = false,
}) => {
  const { total, rects } = computeSegmentLayout(segments);
  const summary =
    total > 0
      ? `${title}: ${rects.map((r) => `${r.label} ${r.pct.toFixed(1)}% (${r.formattedValue ?? r.value.toLocaleString()})`).join(', ')}`
      : `${title}: ${emptyText}`;

  return (
    <div className={compact ? 'space-y-1.5' : 'space-y-2'}>
      <svg
        viewBox="0 0 100 8"
        preserveAspectRatio="none"
        role="img"
        aria-label={summary}
        className="w-full h-2 block rounded-full overflow-hidden bg-surface-elevated"
      >
        {rects.map((r) => (
          <rect
            key={r.key}
            x={r.x}
            y={0}
            width={r.width}
            height={8}
            className={r.colorClass}
            fill="currentColor"
          />
        ))}
      </svg>

      {showLegend && (
        total > 0 ? (
          <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums text-brand-muted">
            {rects.map((r) => (
              <span key={r.key} className="inline-flex items-center gap-1.5">
                <svg viewBox="0 0 8 8" className={`w-2 h-2 shrink-0 ${r.colorClass}`} aria-hidden="true">
                  <rect width="8" height="8" rx="2" fill="currentColor" />
                </svg>
                <span className="text-brand-body">{r.label}</span>
                <span>{r.formattedValue ?? r.value.toLocaleString()}</span>
                <span>({r.pct.toFixed(1)}%)</span>
              </span>
            ))}
          </div>
        ) : (
          <div className="text-xs text-brand-muted">{emptyText}</div>
        )
      )}

      <table className="sr-only">
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">Segment</th>
            <th scope="col">Value</th>
            <th scope="col">Share</th>
          </tr>
        </thead>
        <tbody>
          {rects.map((r) => (
            <tr key={r.key}>
              <td>{r.label}</td>
              <td>{r.formattedValue ?? r.value.toLocaleString()}</td>
              <td>{r.pct.toFixed(1)}%</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
