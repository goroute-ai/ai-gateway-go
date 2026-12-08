import React, { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { BTN_CANCEL, BTN_PRIMARY, Field, INPUT_CLS, Modal } from './Modal';

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  busyLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'warning' | 'primary';
  pending?: boolean;
  reasonLabel?: string;
  reasonPlaceholder?: string;
  onCancel: () => void;
  onConfirm: (reason?: string) => void;
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  busyLabel = 'Working...',
  cancelLabel = 'Cancel',
  variant = 'danger',
  pending = false,
  reasonLabel,
  reasonPlaceholder,
  onCancel,
  onConfirm,
}) => {
  const [reason, setReason] = useState('');

  useEffect(() => {
    if (!open) setReason('');
  }, [open]);

  const confirmCls =
    variant === 'danger'
      ? 'px-4 py-1.5 rounded-md text-xs font-semibold bg-rose-700 hover:bg-rose-600 text-white transition-colors disabled:opacity-50'
      : variant === 'warning'
        ? 'px-4 py-1.5 rounded-md text-xs font-semibold bg-amber-700 hover:bg-amber-800 text-white transition-colors disabled:opacity-50'
        : BTN_PRIMARY;

  return (
    <Modal isOpen={open} onClose={onCancel} title={title} maxWidth="sm" closeOnBackdrop={!pending}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onConfirm(reasonLabel ? reason.trim() || undefined : undefined);
        }}
        aria-busy={pending || undefined}
        className="space-y-4"
      >
        <div className="flex items-start gap-2.5 text-xs text-brand-body leading-relaxed">
          <AlertTriangle
            className={`w-4 h-4 shrink-0 mt-0.5 ${
              variant === 'danger' ? 'text-status-danger' : 'text-status-warning'
            }`}
            aria-hidden="true"
          />
          <p>{description}</p>
        </div>

        {reasonLabel && (
          <Field label={reasonLabel}>
            <input
              id="confirm-dialog-reason"
              name="confirmReason"
              type="text"
              aria-label={reasonLabel}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={reasonPlaceholder || 'Optional audit reason'}
              className={INPUT_CLS}
            />
          </Field>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button type="button" onClick={onCancel} disabled={pending} className={BTN_CANCEL}>
            {cancelLabel}
          </button>
          <button type="submit" disabled={pending} className={confirmCls}>
            {pending ? busyLabel : confirmLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
};
