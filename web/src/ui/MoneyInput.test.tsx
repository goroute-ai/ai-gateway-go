import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MoneyInput } from './MoneyInput';

describe('MoneyInput', () => {
  it('renders labeled USD input with unit and inline error alert', () => {
    const onChange = vi.fn();
    render(
      <MoneyInput
        label="Max Budget"
        unit="USD"
        value="25.00"
        onChange={onChange}
        error="Must be non-negative"
      />
    );
    const input = screen.getByLabelText('Max Budget');
    expect((input as HTMLInputElement).value).toBe('25.00');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByRole('alert').textContent).toBe('Must be non-negative');

    fireEvent.change(input, { target: { value: '50.5' } });
    expect(onChange).toHaveBeenCalledWith('50.5');
  });
});
