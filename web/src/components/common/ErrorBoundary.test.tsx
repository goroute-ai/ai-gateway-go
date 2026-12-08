import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { ErrorBoundary } from './ErrorBoundary';

let shouldThrow = true;

const Boom: React.FC = () => {
  if (shouldThrow) throw new Error('Simulated render crash');
  return <div>Recovered content</div>;
};

describe('ErrorBoundary', () => {
  it('catches render errors and recovers via Retry or Return to Overview', () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReturnHome = vi.fn();
    shouldThrow = true;

    render(
      <ErrorBoundary onReturnHome={onReturnHome}>
        <Boom />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeTruthy();
    expect(screen.getByText('Simulated render crash')).toBeTruthy();

    shouldThrow = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry View' }));
    expect(screen.getByText('Recovered content')).toBeTruthy();

    shouldThrow = true;
    errSpy.mockRestore();
  });

  it('calls onReturnHome when clicking Return to Overview', () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReturnHome = vi.fn();
    shouldThrow = true;

    render(
      <ErrorBoundary onReturnHome={onReturnHome}>
        <Boom />
      </ErrorBoundary>
    );

    shouldThrow = false;
    fireEvent.click(screen.getByRole('button', { name: 'Return to Overview' }));
    expect(onReturnHome).toHaveBeenCalledTimes(1);
    errSpy.mockRestore();
  });
});
