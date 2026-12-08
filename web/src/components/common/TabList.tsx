import React, { useRef } from 'react';

export interface TabItem<T extends string> {
  id: T;
  label: React.ReactNode;
  icon?: React.ReactNode;
}

export interface TabListProps<T extends string> {
  tabs: ReadonlyArray<TabItem<T>>;
  activeTab: T;
  onChange: (id: T) => void;
  ariaLabel: string;
  idPrefix: string;
  variant?: 'underline' | 'pill';
  className?: string;
}

export function tabPanelProps(idPrefix: string, id: string) {
  return {
    role: 'tabpanel' as const,
    id: `${idPrefix}-panel-${id}`,
    'aria-labelledby': `${idPrefix}-tab-${id}`,
  };
}

export function TabList<T extends string>({
  tabs,
  activeTab,
  onChange,
  ariaLabel,
  idPrefix,
  variant = 'underline',
  className = '',
}: TabListProps<T>) {
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (tabs.length === 0) return;
    let nextIndex: number | null = null;
    if (e.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIndex = 0;
    else if (e.key === 'End') nextIndex = tabs.length - 1;

    if (nextIndex !== null) {
      e.preventDefault();
      onChange(tabs[nextIndex].id);
      btnRefs.current[nextIndex]?.focus();
    }
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={
        variant === 'pill'
          ? `flex gap-2 overflow-x-auto ${className}`
          : `flex items-center gap-4 overflow-x-auto ${className}`
      }
    >
      {tabs.map((tab, idx) => {
        const selected = tab.id === activeTab;
        const tabCls =
          variant === 'pill'
            ? `flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
                selected
                  ? 'bg-accent-soft text-accent-primary border border-accent-primary/30 font-semibold'
                  : 'border border-transparent text-brand-muted hover:text-brand-title'
              }`
            : `pb-3 text-xs font-medium border-b-2 flex items-center gap-2 whitespace-nowrap transition-colors ${
                selected
                  ? 'border-accent-primary text-accent-primary font-semibold'
                  : 'border-transparent text-brand-muted hover:text-brand-title'
              }`;

        return (
          <button
            key={tab.id}
            ref={(el) => {
              btnRefs.current[idx] = el;
            }}
            id={`${idPrefix}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={selected}
            aria-controls={selected ? `${idPrefix}-panel-${tab.id}` : undefined}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={tabCls}
          >
            {tab.icon}
            <span>{tab.label}</span>
          </button>
        );
      })}
    </div>
  );
}
