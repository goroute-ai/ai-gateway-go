import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { GuardrailsView } from './GuardrailsView';

const mockUpdate = vi.fn();
const mockGetPolicy = vi.fn();
const mockListDefs = vi.fn();

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    adminKey: 'test-key',
    isUnlocked: true,
    sessionVersion: 1,
    activeOrgId: 'org_default',
    operator: { actor_id: 'admin', role: 'platform_admin', auth_method: 'master_key' },
  }),
}));

vi.mock('../api/admin', () => ({
  adminApi: {
    getGuardrailPolicy: (...args: unknown[]) => mockGetPolicy(...args),
    listGuardrailDefinitions: (...args: unknown[]) => mockListDefs(...args),
    updateGuardrailDefinition: (...args: unknown[]) => mockUpdate(...args),
    setGuardrailPolicy: vi.fn(),
    createGuardrailDefinition: vi.fn(),
    deleteGuardrailDefinition: vi.fn(),
    simulateGuardrails: vi.fn(),
  },
}));

describe('GuardrailsView edit preservation', () => {
  beforeEach(() => {
    mockUpdate.mockReset().mockResolvedValue({});
    mockGetPolicy.mockResolvedValue({ org_id: 'org_default', mode: 'enforce' });
  });

  it('preserves extra config keys, custom provider, and omits empty secrets on edit', async () => {
    mockListDefs.mockResolvedValue({
      data: [
        {
          id: 'grd_custom_1',
          org_id: 'org_default',
          name: 'corp-sdk-driver',
          provider: 'custom_sdk_driver',
          event_hooks: ['pre_call'],
          enabled: true,
          timeout_ms: 1500,
          fail_open: false,
          precedence: 5,
          has_secrets: true,
          config: {
            url: 'https://guard.internal/eval',
            method: 'POST',
            headers: { 'X-Tenant': 'acme' },
            threshold: 0.72,
          },
        },
      ],
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={qc}>
        <GuardrailsView />
      </QueryClientProvider>
    );

    await screen.findAllByText('corp-sdk-driver');
    await user.click(screen.getByTitle('Edit Guardrail'));
    await screen.findByRole('dialog', { name: 'Edit Guardrail: corp-sdk-driver' });

    await user.click(screen.getByRole('button', { name: 'Save Changes' }));

    await waitFor(() => expect(mockUpdate).toHaveBeenCalledTimes(1));
    const [, defId, payload] = mockUpdate.mock.calls[0];
    expect(defId).toBe('grd_custom_1');
    expect(payload.provider).toBe('custom_sdk_driver');
    expect(payload.config).toEqual({
      url: 'https://guard.internal/eval',
      method: 'POST',
      headers: { 'X-Tenant': 'acme' },
      threshold: 0.72,
    });
    expect(payload.secrets).toBeUndefined();
  });
});
