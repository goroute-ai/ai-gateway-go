import React, { useCallback, useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import {
  INPUT_CLS,
  MONO_INPUT_CLS,
  BTN_PRIMARY,
  BTN_CANCEL,
  CARD_CLS,
  THEAD_CLS,
  TH_CLS,
  EMPTY_CLS,
  BTN_ACC,
  BTN_ELEV,
} from '../../ui/styles';

export {
  INPUT_CLS,
  MONO_INPUT_CLS,
  BTN_PRIMARY,
  BTN_CANCEL,
  CARD_CLS,
  THEAD_CLS,
  TH_CLS,
  EMPTY_CLS,
  BTN_ACC,
  BTN_ELEV,
};

const FORM_CONTROL_TAGS = new Set(['input', 'select', 'textarea']);
const openModalStack: symbol[] = [];

export const Field: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => {
  const generatedId = useId();
  const childList = React.Children.toArray(children);
  const controlIndex = childList.findIndex(
    (child) =>
      React.isValidElement(child) &&
      typeof child.type === 'string' &&
      FORM_CONTROL_TAGS.has(child.type)
  );
  const control = controlIndex >= 0 ? childList[controlIndex] : undefined;
  const controlId = React.isValidElement(control)
    ? (control.props as { id?: string }).id || generatedId
    : undefined;
  const labelledChildren = controlId
    ? childList.map((child, index) =>
        index === controlIndex
          ? React.cloneElement(child as React.ReactElement<{ id?: string }>, { id: controlId })
          : child
      )
    : children;

  return (
    <div>
      {controlId ? (
        <label htmlFor={controlId} className="block text-xs font-medium text-brand-body mb-1">
          {label}
        </label>
      ) : (
        <span className="block text-xs font-medium text-brand-body mb-1">{label}</span>
      )}
      {labelledChildren}
    </div>
  );
};

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  maxWidth?: 'sm' | 'md' | 'lg' | 'xl' | '2xl';
  size?: 'sm' | 'md' | 'lg' | 'xl' | '2xl';
  closeOnBackdrop?: boolean;
}

export const Modal: React.FC<ModalProps> = ({
  isOpen,
  onClose,
  title,
  description,
  children,
  maxWidth,
  size,
  closeOnBackdrop = true,
}) => {
  const effectiveSize = size || maxWidth || 'md';
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const previouslyFocusedRef = useRef<HTMLElement | null>(null);
  const modalTokenRef = useRef<symbol | null>(null);
  if (modalTokenRef.current === null) {
    modalTokenRef.current = Symbol('modal');
  }

  const getFocusableElements = useCallback((): HTMLElement[] => {
    const root = dialogRef.current;
    if (!root) return [];
    const selector = [
      'a[href]',
      'button:not([disabled])',
      'textarea:not([disabled])',
      'input:not([disabled])',
      'select:not([disabled])',
      '[tabindex]:not([tabindex="-1"])',
    ].join(',');
    return Array.from(root.querySelectorAll<HTMLElement>(selector));
  }, []);

  useEffect(() => {
    if (!isOpen) return undefined;

    previouslyFocusedRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const frame = requestAnimationFrame(() => {
      const focusable = getFocusableElements();
      if (focusable.length > 0) {
        focusable[0].focus();
      } else {
        dialogRef.current?.focus();
      }
    });

    return () => {
      cancelAnimationFrame(frame);
      const previous = previouslyFocusedRef.current;
      previouslyFocusedRef.current = null;
      if (previous && document.contains(previous)) {
        previous.focus();
      }
    };
  }, [isOpen, getFocusableElements]);

  useEffect(() => {
    if (!isOpen) return undefined;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (openModalStack[openModalStack.length - 1] !== modalTokenRef.current) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== 'Tab') return;

      const focusable = getFocusableElements();
      const root = dialogRef.current;
      if (!root) return;

      if (focusable.length === 0) {
        event.preventDefault();
        root.focus();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;

      if (event.shiftKey) {
        if (active === first || !root.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || !root.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose, getFocusableElements]);

  useEffect(() => {
    if (!isOpen) return undefined;
    const token = modalTokenRef.current!;
    openModalStack.push(token);
    document.body.classList.add('overflow-hidden');
    return () => {
      const idx = openModalStack.lastIndexOf(token);
      if (idx !== -1) openModalStack.splice(idx, 1);
      if (openModalStack.length === 0) {
        document.body.classList.remove('overflow-hidden');
      }
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const widthClasses = {
    sm: 'max-w-sm',
    md: 'max-w-md',
    lg: 'max-w-lg',
    xl: 'max-w-xl',
    '2xl': 'max-w-2xl',
  };

  return (
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions -- keyboard dismissal is handled via Escape in the dialog effect
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60"
      onClick={(e) => {
        if (closeOnBackdrop && e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
        tabIndex={-1}
        className={`w-full ${widthClasses[effectiveSize]} bg-surface-base border border-border rounded-xl shadow-lg overflow-hidden focus:outline-none`}
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-border bg-surface-elevated/60">
          <div>
            <h2 id={titleId} className="text-base font-semibold text-brand-title tracking-tight">{title}</h2>
            {description && <p id={descriptionId} className="text-xs text-brand-muted mt-0.5 leading-relaxed">{description}</p>}
          </div>
          <button
            type="button"
            aria-label="Close dialog"
            onClick={onClose}
            className="text-brand-muted hover:text-brand-title p-1.5 rounded-md hover:bg-surface-elevated transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-6 max-h-[80vh] overflow-y-auto">{children}</div>
      </div>
    </div>
  );
};

export const FormModal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  maxWidth?: 'sm' | 'md' | 'lg' | 'xl' | '2xl';
  onSubmit: () => void;
  pending?: boolean;
  disabled?: boolean;
  submitLabel?: string;
  busyLabel?: string;
  closeOnBackdrop?: boolean;
  children: React.ReactNode;
}> = ({
  open,
  onClose,
  title,
  description,
  maxWidth,
  onSubmit,
  pending = false,
  disabled = false,
  submitLabel = 'Save',
  busyLabel = 'Saving...',
  closeOnBackdrop = false,
  children,
}) => (
  <Modal
    isOpen={open}
    onClose={onClose}
    title={title}
    description={description}
    maxWidth={maxWidth}
    closeOnBackdrop={closeOnBackdrop}
  >
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!pending && !disabled) onSubmit();
      }}
      aria-busy={pending || undefined}
      className="space-y-3"
    >
      {children}
      <div className="flex justify-end gap-2 pt-1">
        <button type="button" onClick={onClose} className={BTN_CANCEL}>Cancel</button>
        <button type="submit" disabled={pending || disabled} className={BTN_PRIMARY}>
          {pending ? busyLabel : submitLabel}
        </button>
      </div>
    </form>
  </Modal>
);
