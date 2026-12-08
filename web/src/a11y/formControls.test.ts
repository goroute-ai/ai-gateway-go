import { describe, expect, it } from 'vitest';

const tsxSources = import.meta.glob<string>('../**/*.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
});

function nonTestSources(): Array<[string, string]> {
  return Object.entries(tsxSources)
    .filter(([rel]) => !rel.endsWith('.test.tsx'))
    .sort(([a], [b]) => a.localeCompare(b));
}

describe('Operator Web UI form accessibility hygiene', () => {
  it('ensures every <input>, <select>, and <textarea> declares both id and name', () => {
    const entries = nonTestSources();
    expect(entries.length).toBeGreaterThan(0);

    const violations: string[] = [];
    const tagRe = /<(input|select|textarea)\b([^>]*?)>/gs;

    for (const [rel, text] of entries) {
      for (const match of text.matchAll(tagRe)) {
        const [, tag, attrs] = match;
        const idx = match.index ?? 0;
        const line = text.slice(0, idx).split('\n').length;
        const hasId = /\bid\s*=/.test(attrs);
        const hasName = /\bname\s*=/.test(attrs);
        if (!hasId || !hasName) {
          violations.push(
            `${rel}:${line} <${tag}> missing ${!hasId ? 'id' : ''}${!hasId && !hasName ? '+' : ''}${!hasName ? 'name' : ''}`
          );
        }
      }
    }

    expect(violations).toEqual([]);
  });

  it('ensures every password input lives in a form with an accessible username field', () => {
    const entries = nonTestSources();
    const violations: string[] = [];

    for (const [rel, text] of entries) {
      if (!/type\s*=\s*(?:"password"|\{[^}]*'password')/.test(text)) {
        continue;
      }
      const hasForm = /<form\b|<FormModal\b/.test(text);
      const hasUsernameField = /autoComplete\s*=\s*"username"/.test(text);
      if (!hasForm || !hasUsernameField) {
        violations.push(
          `${rel}: password input requires <form>/<FormModal> (${hasForm}) and autoComplete="username" (${hasUsernameField})`
        );
      }
    }

    expect(violations).toEqual([]);
  });
});
