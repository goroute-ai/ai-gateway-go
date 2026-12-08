import React from 'react';
import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import { useUrlParam, notifyUrlParamChange } from './useUrlState';

const TABS = ['spend', 'quotas', 'audit'] as const;

const Harness: React.FC = () => {
  const [tab, setTab] = useUrlParam('tab', 'spend', TABS);
  const [query, setQuery] = useUrlParam('q', '');
  return (
    <div>
      <span data-testid="tab">{tab}</span>
      <span data-testid="q">{query}</span>
      <button type="button" onClick={() => setTab('audit')}>Audit</button>
      <button type="button" onClick={() => setTab('spend')}>Spend</button>
      <button type="button" onClick={() => setQuery('gpt-4o')}>Filter</button>
      <button type="button" onClick={() => setQuery('')}>Clear</button>
    </div>
  );
};

describe('useUrlParam', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/ui/finops');
  });

  it('reads initial params and validates against allowed values', () => {
    window.history.replaceState({}, '', '/ui/finops?tab=quotas&q=claude');
    render(<Harness />);
    expect(screen.getByTestId('tab').textContent).toBe('quotas');
    expect(screen.getByTestId('q').textContent).toBe('claude');
  });

  it('falls back to default when URL param is invalid', () => {
    window.history.replaceState({}, '', '/ui/finops?tab=nonexistent');
    render(<Harness />);
    expect(screen.getByTestId('tab').textContent).toBe('spend');
  });

  it('writes non-default values to URL and deletes default/empty values', () => {
    render(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: 'Audit' }));
    expect(window.location.search).toBe('?tab=audit');

    fireEvent.click(screen.getByRole('button', { name: 'Filter' }));
    expect(window.location.search).toBe('?tab=audit&q=gpt-4o');

    fireEvent.click(screen.getByRole('button', { name: 'Spend' }));
    expect(window.location.search).toBe('?q=gpt-4o');

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(window.location.search).toBe('');
  });

  it('updates state when popstate or notifyUrlParamChange fires', () => {
    render(<Harness />);
    window.history.replaceState({}, '', '/ui/finops?tab=audit&q=trace-1');
    fireEvent(window, new PopStateEvent('popstate'));
    expect(screen.getByTestId('tab').textContent).toBe('audit');
    expect(screen.getByTestId('q').textContent).toBe('trace-1');

    window.history.pushState({}, '', '/ui/finops');
    fireEvent(window, new Event('goroute:url-param-change'));
    expect(screen.getByTestId('tab').textContent).toBe('spend');
    expect(screen.getByTestId('q').textContent).toBe('');

    window.history.pushState({}, '', '/ui/finops?tab=quotas&q=abc');
    act(() => {
      notifyUrlParamChange();
    });
    expect(screen.getByTestId('tab').textContent).toBe('quotas');
    expect(screen.getByTestId('q').textContent).toBe('abc');
  });
});
