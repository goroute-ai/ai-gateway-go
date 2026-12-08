import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, fireEvent } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { QuickstartCard } from './QuickstartCard';
import { adminApi } from '../../api/admin';

vi.mock('../../context/AuthContext', () => ({
  useAuth: () => ({
    adminKey: 'sk-gw-test-admin',
    isUnlocked: true,
    sessionVersion: 1,
    activeOrgId: 'org_default',
  }),
}));

vi.mock('../../hooks/usePermissions', () => ({
  usePermissions: () => ({
    canWriteOrg: true,
  }),
}));

vi.mock('../../api/admin', () => ({
  adminApi: {
    listCredentials: vi.fn(),
    listModelGroups: vi.fn(),
    listKeys: vi.fn(),
  },
}));

describe('QuickstartCard', () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders cold-start checklist, navigates on step click, and dismisses cleanly', async () => {
    vi.mocked(adminApi.listCredentials).mockResolvedValue({ data: [] } as never);
    vi.mocked(adminApi.listModelGroups).mockResolvedValue({ data: [] } as never);
    vi.mocked(adminApi.listKeys).mockResolvedValue({ data: [] } as never);
    const onNavigate = vi.fn();

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <QuickstartCard totalRequests={0} onNavigate={onNavigate} />
      </QueryClientProvider>
    );

    expect(await screen.findByText(/Quickstart: First Inference Call \(0\/4 complete\)/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Open Credentials Vault/ }));
    expect(onNavigate).toHaveBeenCalledWith('credentials');

    fireEvent.click(screen.getByRole('button', { name: 'Dismiss quickstart checklist' }));
    expect(screen.queryByRole('region', { name: 'Quickstart checklist' })).toBeNull();
    expect(window.localStorage.getItem('goroute_quickstart_dismissed')).toBe('1');
  });

  it('hides automatically when all 4 steps are complete', async () => {
    vi.mocked(adminApi.listCredentials).mockResolvedValue({ data: [{ id: 'c1' }] } as never);
    vi.mocked(adminApi.listModelGroups).mockResolvedValue({ data: [{ id: 'g1' }] } as never);
    vi.mocked(adminApi.listKeys).mockResolvedValue({ data: [{ id: 'k1' }] } as never);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { container } = render(
      <QueryClientProvider client={qc}>
        <QuickstartCard totalRequests={5} />
      </QueryClientProvider>
    );

    await vi.waitFor(() => expect(adminApi.listKeys).toHaveBeenCalled());
    expect(container.firstChild).toBeNull();
  });
});
