import { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { FormModal, Modal } from './Modal';

function Harness() {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button type="button" onClick={() => setOpen(true)}>
        Open dialog
      </button>
      <Modal
        isOpen={open}
        onClose={() => setOpen(false)}
        title="Test Dialog"
        description="Dialog description"
      >
        <button type="button">First action</button>
        <button type="button">Second action</button>
      </Modal>
    </div>
  );
}

async function openDialog() {
  const user = userEvent.setup();
  render(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Open dialog' }));
  const dialog = await screen.findByRole('dialog', { name: 'Test Dialog' });
  return { user, dialog };
}

describe('Modal accessibility', () => {
  it('exposes dialog semantics and a labelled close control', async () => {
    const { dialog } = await openDialog();

    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog).toHaveAccessibleDescription('Dialog description');
    expect(screen.getByRole('button', { name: 'Close dialog' })).toBeInTheDocument();
  });

  it('moves focus into the dialog when opened', async () => {
    await openDialog();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Close dialog' })).toHaveFocus();
    });
  });

  it('traps Tab and Shift+Tab inside the dialog', async () => {
    await openDialog();

    const closeButton = screen.getByRole('button', { name: 'Close dialog' });
    const secondAction = screen.getByRole('button', { name: 'Second action' });

    secondAction.focus();
    fireEvent.keyDown(secondAction, { key: 'Tab' });
    expect(closeButton).toHaveFocus();

    closeButton.focus();
    fireEvent.keyDown(closeButton, { key: 'Tab', shiftKey: true });
    expect(secondAction).toHaveFocus();
  });

  it('closes on Escape and restores focus to the trigger', async () => {
    const { user } = await openDialog();

    await user.keyboard('{Escape}');

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Open dialog' })).toHaveFocus();
    });
  });

  it('closes read-only Modal on backdrop click and unlocks body scroll', async () => {
    const { user, dialog } = await openDialog();
    expect(document.body.classList.contains('overflow-hidden')).toBe(true);

    await user.click(dialog.parentElement!);

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.body.classList.contains('overflow-hidden')).toBe(false);
  });

  it('keeps FormModal submitLabel when disabled for validation and shows busyLabel only when pending', async () => {
    const onSubmit = vi.fn();
    const onClose = vi.fn();
    const { rerender } = render(
      <FormModal open onClose={onClose} title="Create Item" onSubmit={onSubmit} disabled submitLabel="Create" busyLabel="Creating...">
        <input id="t-name" name="tName" aria-label="Name" />
      </FormModal>
    );

    const submitBtn = screen.getByRole('button', { name: 'Create' });
    expect(submitBtn).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Saving...' })).not.toBeInTheDocument();

    // FormModal protects unsaved input by ignoring backdrop clicks by default
    fireEvent.click(screen.getByRole('dialog').parentElement!);
    expect(onClose).not.toHaveBeenCalled();

    rerender(
      <FormModal open onClose={onClose} title="Create Item" onSubmit={onSubmit} pending submitLabel="Create" busyLabel="Creating...">
        <input id="t-name" name="tName" aria-label="Name" />
      </FormModal>
    );
    const busyBtn = screen.getByRole('button', { name: 'Creating...' });
    expect(busyBtn).toBeDisabled();
  });

  it('handles stacked modals by only dismissing the topmost modal on Escape and keeping scroll locked', async () => {
    function StackedHarness() {
      const [parentOpen, setParentOpen] = useState(true);
      const [childOpen, setChildOpen] = useState(true);
      return (
        <>
          <Modal isOpen={parentOpen} onClose={() => setParentOpen(false)} title="Parent Modal">
            <button type="button">Parent action</button>
          </Modal>
          <Modal isOpen={childOpen} onClose={() => setChildOpen(false)} title="Child Confirm">
            <button type="button">Child action</button>
          </Modal>
        </>
      );
    }

    const user = userEvent.setup();
    render(<StackedHarness />);
    expect(screen.getByRole('dialog', { name: 'Parent Modal' })).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Child Confirm' })).toBeInTheDocument();
    expect(document.body.classList.contains('overflow-hidden')).toBe(true);

    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Child Confirm' })).not.toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Parent Modal' })).toBeInTheDocument();
    expect(document.body.classList.contains('overflow-hidden')).toBe(true);

    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Parent Modal' })).not.toBeInTheDocument();
    expect(document.body.classList.contains('overflow-hidden')).toBe(false);
  });
});
