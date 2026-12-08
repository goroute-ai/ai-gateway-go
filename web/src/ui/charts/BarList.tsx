import React from 'react';

export interface BarListItem {
  key: string;
  label: string;
  value: number;
  formattedValue: string;
  secondary?: string;
}

export interface BarListProps {
  title: string;
  items: ReadonlyArray<BarListItem>;
  totalValue?: number;
  maxItems?: number;
  barClass?: string;
  emptyText?: string;
  selectedKey?: string;
  onSelect?: (key: string) => void;
  formatOtherValue?: (sum: number) => string;
}

export function collapseBarItems(
  items: ReadonlyArray<BarListItem>,
  maxItems?: number,
  formatOtherValue?: (sum: number) => string
): BarListItem[] {
  const sorted = [...items]
    .filter((it) => Number.isFinite(it.value) && it.value >= 0)
    .sort((a, b) => b.value - a.value);
  if (!maxItems || sorted.length <= maxItems) return sorted;
  const head = sorted.slice(0, maxItems);
  const tail = sorted.slice(maxItems);
  const tailSum = tail.reduce((s, it) => s + it.value, 0);
  if (tailSum <= 0) return head;
  return [
    ...head,
    {
      key: '__other__',
      label: `Other (${tail.length})`,
      value: tailSum,
      formattedValue: formatOtherValue ? formatOtherValue(tailSum) : tailSum.toLocaleString(),
    },
  ];
}

export const BarList: React.FC<BarListProps> = ({
  title,
  items,
  totalValue,
  maxItems,
  barClass = 'text-chart-1',
  emptyText = 'No data yet',
  selectedKey,
  onSelect,
  formatOtherValue,
}) => {
  const visible = collapseBarItems(items, maxItems, formatOtherValue);
  const sumAll = items.reduce((s, it) => s + (Number.isFinite(it.value) && it.value > 0 ? it.value : 0), 0);
  const denom = totalValue && totalValue > 0 ? totalValue : sumAll;
  const maxVal = visible.reduce((m, it) => Math.max(m, it.value), 0);

  if (visible.length === 0) {
    return <div className="text-xs text-brand-muted py-4 text-center">{emptyText}</div>;
  }

  return (
    <div className="space-y-2" role="region" aria-label={title}>
      {visible.map((item) => {
        const sharePct = denom > 0 ? (item.value / denom) * 100 : 0;
        const barWidth = maxVal > 0 ? (item.value / maxVal) * 100 : 0;
        const clickable = Boolean(onSelect) && item.key !== '' && item.key !== '__other__';
        const isSelected = Boolean(selectedKey) && selectedKey === item.key;

        const inner = (
          <div className="space-y-1 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-mono text-brand-body" title={item.label}>
                {item.label}
              </span>
              <span className="font-mono tabular-nums text-brand-title shrink-0">
                {item.formattedValue}
                <span className="text-brand-muted ml-1">({sharePct.toFixed(1)}%)</span>
              </span>
            </div>
            <svg
              viewBox="0 0 100 6"
              preserveAspectRatio="none"
              className="w-full h-1.5 block rounded-full overflow-hidden bg-surface-elevated"
              aria-hidden="true"
            >
              <rect
                x={0}
                y={0}
                width={Math.min(100, Math.max(0, barWidth))}
                height={6}
                className={barClass}
                fill="currentColor"
              />
            </svg>
          </div>
        );

        if (clickable) {
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => onSelect?.(item.key)}
              aria-pressed={isSelected}
              className={`w-full text-left rounded p-1.5 transition-colors ${
                isSelected
                  ? 'bg-accent-soft border border-accent-primary/30'
                  : 'hover:bg-surface-elevated/60 border border-transparent'
              }`}
            >
              {inner}
            </button>
          );
        }

        return (
          <div key={item.key} className="px-1 py-0.5">
            {inner}
          </div>
        );
      })}
    </div>
  );
};
