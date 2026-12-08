import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { RangeBar } from './RangeBar';
import { SegmentedBar, computeSegmentLayout } from './SegmentedBar';
import { BarList, collapseBarItems } from './BarList';
import { Histogram, normalizeHistogramCounts } from './Histogram';
import { PipelineDiagram } from './PipelineDiagram';

describe('CSP-safe micro-SVG charts', () => {
  it('RangeBar renders role="img", aria-label, fallback table, and zero inline styles', () => {
    const { container } = render(
      <RangeBar title="Latency Distribution" p50={42} p95={180} p99={310} avg={74} />
    );
    const img = screen.getByRole('img', { name: /Latency Distribution: P50 42 ms, P95 180 ms, P99 310 ms/ });
    expect(img).toBeTruthy();
    expect(container.querySelector('table')).toBeTruthy();
    expect(container.querySelector('[style]')).toBeNull();
  });

  it('SegmentedBar computes exact proportional widths without artificial 2% floors', () => {
    const { rects } = computeSegmentLayout([
      { key: 'a', label: 'A', value: 999, colorClass: 'text-chart-1' },
      { key: 'b', label: 'B', value: 1, colorClass: 'text-chart-2' },
    ]);
    expect(rects).toHaveLength(2);
    expect(rects[1].width).toBeCloseTo(0.1, 2);

    const { container } = render(
      <SegmentedBar
        title="Cache Mix"
        segments={[
          { key: 'hit', label: 'Hits', value: 80, colorClass: 'text-status-success' },
          { key: 'miss', label: 'Misses', value: 20, colorClass: 'text-chart-4' },
        ]}
      />
    );
    expect(screen.getByRole('img', { name: /Cache Mix: Hits 80\.0%/ })).toBeTruthy();
    expect(container.querySelector('[style]')).toBeNull();
  });

  it('BarList collapses tail into Other and supports cross-filter click callbacks', () => {
    const collapsed = collapseBarItems(
      [
        { key: 'a', label: 'A', value: 50, formattedValue: '$50' },
        { key: 'b', label: 'B', value: 30, formattedValue: '$30' },
        { key: 'c', label: 'C', value: 15, formattedValue: '$15' },
        { key: 'd', label: 'D', value: 5, formattedValue: '$5' },
      ],
      2,
      (sum) => `$${sum}`
    );
    expect(collapsed).toHaveLength(3);
    expect(collapsed[2]).toMatchObject({ key: '__other__', label: 'Other (2)', value: 20, formattedValue: '$20' });

    const onSelect = vi.fn();
    render(<BarList title="Spend" items={collapsed} onSelect={onSelect} selectedKey="a" />);
    fireEvent.click(screen.getByRole('button', { name: /B/ }));
    expect(onSelect).toHaveBeenCalledWith('b');
    // "Other" tail bucket is non-clickable
    expect(screen.queryByRole('button', { name: /Other/ })).toBeNull();
  });

  it('Histogram renders buckets with accessible summary, de-cumulates cumulative buckets, and keeps fallback table', () => {
    expect(normalizeHistogramCounts([10, 10, 10], true)).toEqual([10, 0, 0]);
    expect(normalizeHistogramCounts([4, 9, 12], true)).toEqual([4, 5, 3]);

    const { container } = render(
      <Histogram title="Guardrail latency" buckets={[10, 10, 10]} boundsMs={[5, 25]} cumulative />
    );
    expect(screen.getByRole('img', { name: /Guardrail latency: 10 samples/ })).toBeTruthy();
    expect(container.querySelectorAll('tbody tr')).toHaveLength(3);
    expect(container.querySelector('[style]')).toBeNull();
  });

  it('PipelineDiagram renders ordered evaluation stages', () => {
    render(
      <PipelineDiagram
        title="Guardrail Pipeline"
        stages={[
          { key: 'req', label: 'Request' },
          { key: 'builtin', label: 'Built-in Policy', detail: 'enforce' },
          { key: 'llm', label: 'Upstream LLM' },
        ]}
      />
    );
    expect(screen.getByRole('region', { name: 'Guardrail Pipeline' })).toBeTruthy();
    expect(screen.getAllByRole('listitem')).toHaveLength(3);
  });
});
