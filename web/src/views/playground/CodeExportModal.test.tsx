import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CodeExportModal } from './CodeExportModal';

describe('CodeExportModal', () => {
  it('emits top_p, max_tokens, goroute_extensions, and timeout Go client across all 4 languages', async () => {
    const user = userEvent.setup();
    render(
      <CodeExportModal
        isOpen
        onClose={vi.fn()}
        virtualKey="sk-gw-test"
        activeModel="fast"
        systemPrompt="Be concise."
        messages={[{ id: 'm1', role: 'user', content: 'ping', timestamp: '2026-01-01T00:00:00Z' }]}
        temperature={0.4}
        maxTokens={512}
        topP={0.85}
        streamMode={false}
        seed={42}
        extensions={{ allowed_region: 'us-east-1', tags: ['tier:fast'] }}
        cacheHeaders={{ 'X-Gateway-Cache-Control': 'enabled' }}
        copiedSnippet={false}
        onCopy={vi.fn()}
      />
    );

    const getCode = () => document.querySelector('pre code')?.textContent || '';

    // curl
    expect(getCode()).toContain('"top_p": 0.85');
    expect(getCode()).toContain('"max_tokens": 512');
    expect(getCode()).toContain('"goroute_extensions"');
    expect(getCode()).toContain('X-Gateway-Cache-Control: enabled');

    // python
    await user.click(screen.getByRole('button', { name: 'python' }));
    expect(getCode()).toContain('top_p=0.85');
    expect(getCode()).toContain('max_tokens=512');
    expect(getCode()).toContain('extra_body={"goroute_extensions":');

    // ts
    await user.click(screen.getByRole('button', { name: 'ts' }));
    expect(getCode()).toContain('await fetch(');
    expect(getCode()).toContain('"top_p": 0.85');
    expect(getCode()).toContain('"goroute_extensions"');

    // go
    await user.click(screen.getByRole('button', { name: 'go' }));
    expect(getCode()).toContain('Timeout: 60 * time.Second');
    expect(getCode()).not.toContain('http.DefaultClient');
    expect(getCode()).toContain('top_p');
    expect(getCode()).toContain('max_tokens');
    expect(getCode()).toContain('goroute_extensions');
  });
});
