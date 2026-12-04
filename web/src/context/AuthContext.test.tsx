import { useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider, useAuth } from './AuthContext';
import { adminApi, authApi } from '../api/admin';

vi.mock('../api/admin', () => ({
  authApi: {
    getMe: vi.fn(),
    logout: vi.fn(),
  },
  adminApi: {
    listOrgs: vi.fn(),
  },
}));

const getMe = vi.mocked(authApi.getMe);
const listOrgs = vi.mocked(adminApi.listOrgs);

function Probe() {
  const auth = useAuth();
  const [error, setError] = useState('');
  return (
    <div>
      <span data-testid="mode">{auth.authMode}</span>
      <span data-testid="unlocked">{String(auth.isUnlocked)}</span>
      <span data-testid="bootstrapping">{String(auth.isBootstrapping)}</span>
      <span data-testid="org">{auth.activeOrgId}</span>
      <span data-testid="email">{auth.currentUser?.email || ''}</span>
      <span data-testid="error">{error}</span>
      <button type="button" onClick={() => auth.unlockWithKey('  sk-gw-admin  ').catch((err) => setError(err.message))}>
        Unlock
      </button>
      <button type="button" onClick={() => auth.lock()}>
        Lock
      </button>
    </div>
  );
}

function renderProvider() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <Probe />
      </AuthProvider>
    </QueryClientProvider>
  );
}

beforeEach(() => {
  getMe.mockReset();
  listOrgs.mockReset();
  listOrgs.mockResolvedValue({ data: [{ id: 'org_default' }] } as never);
});

describe('AuthProvider', () => {
  it('falls back to a locked state when session bootstrap fails', async () => {
    getMe.mockRejectedValue(new Error('no session'));

    renderProvider();

    await waitFor(() => expect(screen.getByTestId('bootstrapping')).toHaveTextContent('false'));
    expect(screen.getByTestId('mode')).toHaveTextContent('none');
    expect(screen.getByTestId('unlocked')).toHaveTextContent('false');
  });

  it('unlocks with a trimmed master key, selects an org, and locks again', async () => {
    getMe
      .mockRejectedValueOnce(new Error('no session'))
      .mockResolvedValue({
        operator: {
          actor_id: 'operator',
          role: 'org_admin',
          auth_method: 'master_key',
          org_id: 'org_team',
        },
        user: { id: 'u1', email: 'admin@example.com' },
      } as never);
    listOrgs.mockResolvedValue({ data: [{ id: 'org_team' }, { id: 'org_other' }] } as never);

    const user = userEvent.setup();
    renderProvider();
    await waitFor(() => expect(screen.getByTestId('bootstrapping')).toHaveTextContent('false'));

    await user.click(screen.getByRole('button', { name: 'Unlock' }));

    await waitFor(() => expect(screen.getByTestId('mode')).toHaveTextContent('master_key'));
    expect(getMe).toHaveBeenLastCalledWith('sk-gw-admin');
    expect(screen.getByTestId('unlocked')).toHaveTextContent('true');
    expect(screen.getByTestId('email')).toHaveTextContent('admin@example.com');
    expect(screen.getByTestId('org')).toHaveTextContent('org_team');

    await user.click(screen.getByRole('button', { name: 'Lock' }));

    await waitFor(() => expect(screen.getByTestId('mode')).toHaveTextContent('none'));
    expect(screen.getByTestId('unlocked')).toHaveTextContent('false');
    expect(screen.getByTestId('email')).toHaveTextContent('');
  });

  it('surfaces unlock failures and keeps the session locked', async () => {
    getMe.mockRejectedValue(new Error('no session'));

    const user = userEvent.setup();
    renderProvider();
    await waitFor(() => expect(screen.getByTestId('bootstrapping')).toHaveTextContent('false'));

    await user.click(screen.getByRole('button', { name: 'Unlock' }));

    await waitFor(() => expect(screen.getByTestId('error')).toHaveTextContent('no session'));
    expect(screen.getByTestId('mode')).toHaveTextContent('none');
    expect(screen.getByTestId('unlocked')).toHaveTextContent('false');
  });
});
