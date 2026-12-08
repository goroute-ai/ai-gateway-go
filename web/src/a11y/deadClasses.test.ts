import { describe, expect, it } from 'vitest';

const sourceModules = import.meta.glob<string>(['../**/*.tsx', '../**/*.ts', '../**/*.css'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

function nonTestSources(): Array<[string, string]> {
  return Object.entries(sourceModules)
    .filter(
      ([rel]) =>
        !rel.endsWith('.test.ts') &&
        !rel.endsWith('.test.tsx') &&
        !rel.endsWith('.gen.ts') &&
        !rel.includes('/test/')
    )
    .sort(([a], [b]) => a.localeCompare(b));
}

describe('source hygiene guards', () => {
  it('contains zero dead/hallucinated Tailwind classes or native window.confirm calls', () => {
    const entries = nonTestSources();
    expect(entries.length).toBeGreaterThan(0);

    const forbidden: Array<{ name: string; re: RegExp }> = [
      { name: 'py-0.2', re: /\bpy-0\.2\b/ },
      { name: 'animate-in', re: /\banimate-in\b/ },
      { name: 'zoom-in-95', re: /\bzoom-in-95\b/ },
      { name: 'text-status-error', re: /\btext-status-error\b/ },
      { name: 'window.confirm/confirm(', re: /\b(?:window\.)?confirm\(/ },
      { name: 'undefined accent shades', re: /\b(?:bg|text|border)-accent-(?:darker|darkest|lighter|lightest)\b/ },
      { name: 'sub-12px font size', re: /\btext-\[(?:[0-9]|1[01])px\]/ },
    ];
    const violations: string[] = [];

    for (const [rel, text] of entries) {
      const lines = text.split('\n');
      lines.forEach((line, i) => {
        for (const rule of forbidden) {
          if (rule.re.test(line)) {
            violations.push(`${rel}:${i + 1} matched forbidden pattern ${rule.name}`);
          }
        }
      });
    }
    expect(violations).toEqual([]);
  });

  it('preserves keyboard focus rings and guards pulse animations with motion-safe', () => {
    const entries = nonTestSources();
    const violations: string[] = [];
    for (const [rel, text] of entries) {
      const lines = text.split('\n');
      lines.forEach((line, i) => {
        // Only the programmatic modal dialog wrapper (tabIndex={-1}) may suppress its outer focus outline.
        if (/\bfocus:outline-none\b/.test(line) && !rel.endsWith('/Modal.tsx')) {
          violations.push(`${rel}:${i + 1} uses focus:outline-none on an interactive element`);
        }
        if (/(?<!motion-safe:)\banimate-pulse\b/.test(line)) {
          violations.push(`${rel}:${i + 1} uses unguarded animate-pulse without motion-safe:`);
        }
      });
    }
    expect(violations).toEqual([]);
  });

  it('never uses parseFloat * 1_000_000 for micro-dollar conversion', () => {
    const entries = nonTestSources();
    const violations: string[] = [];
    const re = /parseFloat\([^)]*\)\s*\*\s*1[_0]+/;
    for (const [rel, text] of entries) {
      const lines = text.split('\n');
      lines.forEach((line, i) => {
        if (re.test(line)) {
          violations.push(`${rel}:${i + 1} uses float multiplication for micro-dollars`);
        }
      });
    }
    expect(violations).toEqual([]);
  });
});
