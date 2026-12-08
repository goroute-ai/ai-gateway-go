import React, { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import { NAV_META, NAV_SECTIONS, NavView } from './navMeta';

export type { NavView } from './navMeta';

interface SidebarProps {
  activeView: NavView;
  onSelectView: (view: NavView) => void;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
  triggerRef?: React.RefObject<HTMLButtonElement>;
}

const FOCUSABLE_SEL = 'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])';

export const Sidebar: React.FC<SidebarProps> = ({
  activeView,
  onSelectView,
  mobileOpen = false,
  onCloseMobile,
  triggerRef,
}) => {
  const asideRef = useRef<HTMLElement>(null);
  const wasMobileOpen = useRef(false);
  const onCloseMobileRef = useRef(onCloseMobile);
  onCloseMobileRef.current = onCloseMobile;

  useEffect(() => {
    if (!mobileOpen) {
      if (wasMobileOpen.current) {
        wasMobileOpen.current = false;
        triggerRef?.current?.focus();
      }
      return;
    }
    wasMobileOpen.current = true;
    const asideEl = asideRef.current;
    const focusables = asideEl
      ? Array.from(asideEl.querySelectorAll<HTMLElement>(FOCUSABLE_SEL))
      : [];
    focusables[0]?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseMobileRef.current?.();
        return;
      }
      if (e.key === 'Tab' && asideEl) {
        const nodes = Array.from(asideEl.querySelectorAll<HTMLElement>(FOCUSABLE_SEL));
        if (nodes.length === 0) return;
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        if (!asideEl.contains(document.activeElement)) {
          e.preventDefault();
          first.focus();
        } else if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    const mql = typeof window.matchMedia === 'function' ? window.matchMedia('(min-width: 1024px)') : null;
    if (mql?.matches) {
      onCloseMobileRef.current?.();
      return;
    }
    const onBreakpoint = (ev: MediaQueryListEvent) => {
      if (ev.matches) onCloseMobileRef.current?.();
    };
    mql?.addEventListener?.('change', onBreakpoint);

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      mql?.removeEventListener?.('change', onBreakpoint);
    };
  }, [mobileOpen, triggerRef]);

  const handleSelect = (view: NavView) => {
    onSelectView(view);
    if (mobileOpen) onCloseMobile?.();
  };

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
          aria-hidden="true"
          onClick={onCloseMobile}
        />
      )}
      <aside
        id="primary-nav-sidebar"
        ref={asideRef}
        aria-label={mobileOpen ? 'Primary navigation drawer' : undefined}
        className={`${
          mobileOpen
            ? 'fixed inset-y-0 left-0 z-50 flex w-64 shadow-xl'
            : 'hidden lg:flex w-60 sticky top-16 h-[calc(100vh-4rem)]'
        } border-r border-border bg-surface-base flex-col shrink-0 select-none overflow-y-auto`}
      >
        {mobileOpen && (
          <div className="flex items-center justify-between px-4 h-14 border-b border-border lg:hidden">
            <span className="text-xs font-semibold text-brand-title">Navigation</span>
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation"
              className="p-1.5 rounded-md text-brand-muted hover:text-brand-title hover:bg-surface-elevated transition-colors"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <nav aria-label="Primary" className="p-3 space-y-4 flex-1">
          {NAV_SECTIONS.map((section) => (
            <div key={section.title} className="space-y-1">
              <div className="px-3 pt-1 pb-1 text-xs font-medium text-brand-muted">
                {section.title}
              </div>
              {section.items.map((viewId) => {
                const item = NAV_META[viewId];
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-[0.55rem] text-xs font-medium transition-colors duration-150 whitespace-nowrap ${
                      isActive
                        ? 'bg-accent-soft text-accent-primary border border-accent-primary/30 font-semibold'
                        : 'text-brand-muted hover:text-brand-title hover:bg-surface-elevated/80 border border-transparent hover:border-border'
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 shrink-0 ${isActive ? 'text-accent-primary' : 'text-brand-muted'}`}
                      aria-hidden="true"
                    />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-border text-xs text-brand-muted flex items-center justify-between font-mono">
          <span>GoRoute v{__APP_VERSION__}</span>
        </div>
      </aside>
    </>
  );
};
