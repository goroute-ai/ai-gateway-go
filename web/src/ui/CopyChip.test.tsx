import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import { CopyChip } from './CopyChip';

describe('CopyChip', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('truncates long values, copies full value, resets timer on rapid clicks, and cleans up on unmount', () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const { unmount } = render(
      <CopyChip value="org_1234567890abcdefghij" label="Organization ID" truncateAt={12} />
    );
    const btn = screen.getByRole('button', { name: 'Copy org_12345678… (Organization ID)' });
    expect(btn.textContent).toContain('org_12345678…');

    fireEvent.click(btn);
    expect(writeText).toHaveBeenCalledWith('org_1234567890abcdefghij');
    expect(btn.getAttribute('aria-label')).toBe('Copied org_12345678… (Organization ID)');

    // Rapid second click at 1000ms must extend the timer rather than resetting at 1600ms
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    fireEvent.click(btn);
    act(() => {
      vi.advanceTimersByTime(800);
    });
    expect(btn.getAttribute('aria-label')).toBe('Copied org_12345678… (Organization ID)');

    act(() => {
      vi.advanceTimersByTime(800);
    });
    expect(btn.getAttribute('aria-label')).toBe('Copy org_12345678… (Organization ID)');

    // Clicking then unmounting leaves no pending timers
    fireEvent.click(btn);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
