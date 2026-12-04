import { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { Modal } from './Modal';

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
});
