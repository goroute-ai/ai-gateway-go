import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ProgressMeter, computeMeterMetrics } from './ProgressMeter';

describe('ProgressMeter', () => {
  it('computes pure BigInt integer micro-dollar percentages, honest thresholds, and sanitizes edge inputs', () => {
    expect(computeMeterMetrics(500_000, 1_000_000)).toMatchObject({ pct: 50, actualPct: 50, tone: 'accent' });
    expect(computeMeterMetrics(800_000, 1_000_000)).toMatchObject({ pct: 80, actualPct: 80, tone: 'warning' });
    expect(computeMeterMetrics(960_000, 1_000_000)).toMatchObject({ pct: 96, actualPct: 96, tone: 'danger' });
    expect(computeMeterMetrics(1_500_000, 1_000_000)).toMatchObject({ pct: 100, actualPct: 150, tone: 'danger' });
    expect(computeMeterMetrics(-500_000, 1_000_000)).toMatchObject({ pct: 0, actualPct: 0, safeSpent: 0 });
    expect(computeMeterMetrics(Number.NaN, Number.NaN)).toMatchObject({ pct: 0, effectiveCap: 0 });
    expect(computeMeterMetrics(500_000, 1_000_000, 800_000, 1_000_000)).toMatchObject({
      pct: 25,
      actualPct: 25,
      basePct: 50,
      softPct: 40,
      tone: 'accent',
      effectiveCap: 2_000_000,
    });
  });

  it('renders an accessible progressbar with honest over-cap label and hides when cap is 0 or NaN', () => {
    const { container, rerender } = render(
      <ProgressMeter spentMicros={15_000_000} capMicros={10_000_000} softCapMicros={6_000_000} label="Key budget" />
    );
    const bar = screen.getByRole('progressbar');
    expect(bar.getAttribute('aria-valuenow')).toBe('100');
    expect(bar.getAttribute('aria-label')).toContain('(150%)');

    rerender(<ProgressMeter spentMicros={0} capMicros={0} />);
    expect(container.firstChild).toBeNull();

    rerender(<ProgressMeter spentMicros={100} capMicros={Number.NaN} />);
    expect(container.firstChild).toBeNull();
  });
});
