import React, { useState } from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { TabList, tabPanelProps } from './TabList';

const Harness: React.FC = () => {
  const [active, setActive] = useState<'one' | 'two' | 'three'>('one');
  return (
    <div>
      <TabList
        idPrefix="demo"
        ariaLabel="Demo sections"
        activeTab={active}
        onChange={setActive}
        tabs={[
          { id: 'one', label: 'First' },
          { id: 'two', label: 'Second' },
          { id: 'three', label: 'Third' },
        ]}
      />
      <div {...tabPanelProps('demo', active)}>Panel {active}</div>
    </div>
  );
};

describe('TabList accessibility and roving keyboard navigation', () => {
  it('sets role, aria-selected, aria-controls, and roving tabIndex', () => {
    render(<Harness />);
    const tablist = screen.getByRole('tablist', { name: 'Demo sections' });
    expect(tablist).toBeTruthy();

    const first = screen.getByRole('tab', { name: 'First' });
    const second = screen.getByRole('tab', { name: 'Second' });
    expect(first.getAttribute('aria-selected')).toBe('true');
    expect(first.getAttribute('tabindex')).toBe('0');
    expect(first.getAttribute('aria-controls')).toBe('demo-panel-one');
    expect(second.getAttribute('aria-selected')).toBe('false');
    expect(second.getAttribute('tabindex')).toBe('-1');
    expect(second.getAttribute('aria-controls')).toBeNull();

    const panel = screen.getByRole('tabpanel');
    expect(panel.id).toBe('demo-panel-one');
    expect(panel.getAttribute('aria-labelledby')).toBe('demo-tab-one');
  });

  it('navigates with ArrowRight, ArrowLeft, End, and Home', () => {
    render(<Harness />);
    const first = screen.getByRole('tab', { name: 'First' });
    const second = screen.getByRole('tab', { name: 'Second' });
    const third = screen.getByRole('tab', { name: 'Third' });

    first.focus();
    fireEvent.keyDown(first, { key: 'ArrowRight' });
    expect(second.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(second);

    fireEvent.keyDown(second, { key: 'End' });
    expect(third.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(third);

    fireEvent.keyDown(third, { key: 'ArrowRight' });
    expect(first.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(first);

    fireEvent.keyDown(first, { key: 'ArrowLeft' });
    expect(third.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(third);

    fireEvent.keyDown(third, { key: 'Home' });
    expect(first.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(first);
  });
});
