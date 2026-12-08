import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { OverviewView } from './OverviewView';
import { adminApi } from '../api/admin';
import type { TelemetrySnapshot } from '../types';

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    adminKey: 'sk-gw-test-admin',
    isUnlocked: true,
    sessionVersion: 1,
    activeOrgId: 'org_default',
  }),
}));

vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({
    isPlatformAdmin: true,
    canWriteOrg: true,
  }),
}));

vi.mock('../api/admin', () => ({
  adminApi: {
    getTelemetryMetrics: vi.fn(),
    listDeploymentHealth: vi.fn(),
    probeHealth: vi.fn(),
    invalidateCache: vi.fn(),
    listCredentials: vi.fn().mockResolvedValue({ data: [{ id: 'c1' }] }),
    listModelGroups: vi.fn().mockResolvedValue({ data: [{ id: 'g1' }] }),
    listKeys: vi.fn().mockResolvedValue({ data: [{ id: 'k1' }] }),
  },
}));

const getTelemetryMock = vi.mocked(adminApi.getTelemetryMetrics);
const listHealthMock = vi.mocked(adminApi.listDeploymentHealth);

function baseSnapshot(overrides: Partial<TelemetrySnapshot> = {}): TelemetrySnapshot {
  return {
    generated_at: '2026-12-05T10:00:00Z',
    total_requests: 100,
    total_errors: 0,
    global_error_rate: 0,
    avg_latency_ms: 42,
    p50_latency_ms: 35,
    p95_latency_ms: 80,
    p99_latency_ms: 110,
    avg_ttft_ms: 18,
    p95_ttft_ms: 30,
    avg_routing_overhead_micros: 120,
    p95_routing_overhead_micros: 250,
    total_fallbacks: 0,
    fallback_rate: 0,
    total_retries: 0,
    cache_hits: 10,
    cache_misses: 90,
    cache_hit_rate: 0.1,
    providers: {},
    deployments: {},
    ...overrides,
  };
}

function renderOverview() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <OverviewView onNavigateToPlayground={vi.fn()} onNavigateToConfig={vi.fn()} />
    </QueryClientProvider>
  );
}

describe('OverviewView OTLP status & export health badge', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    listHealthMock.mockResolvedValue({ deployments: [] } as never);
  });

  it('renders disabled state when otel_enabled is false', async () => {
    getTelemetryMock.mockResolvedValue(baseSnapshot({ otel_enabled: false }));
    renderOverview();
    expect(await screen.findByText('OTLP: Disabled (UI Snapshot Only)')).toBeTruthy();
  });

  it('renders no-endpoint warning when otel_enabled is true with empty signals', async () => {
    getTelemetryMock.mockResolvedValue(baseSnapshot({ otel_enabled: true, otel_signals: [] }));
    renderOverview();
    expect(await screen.findByText('OTLP: Enabled (No Endpoint)')).toBeTruthy();
  });

  it('renders active 3-signal badge cleanly when export errors are zero', async () => {
    getTelemetryMock.mockResolvedValue(
      baseSnapshot({
        otel_enabled: true,
        otel_signals: ['traces', 'metrics', 'logs'],
        otel_export_errors: 0,
      })
    );
    renderOverview();
    const badge = await screen.findByText('OTLP: traces · metrics · logs');
    expect(badge).toBeTruthy();
    const button = badge.closest('button');
    expect(button?.getAttribute('title')).toBe('Inspect OpenTelemetry (OTLP) runtime configuration');
  });

  it('renders export error count and sanitized error tooltip when otel_export_errors > 0', async () => {
    getTelemetryMock.mockResolvedValue(
      baseSnapshot({
        otel_enabled: true,
        otel_signals: ['traces', 'metrics', 'logs'],
        otel_export_errors: 4,
        otel_export_last_error: 'collector 503 Service Unavailable',
      })
    );
    renderOverview();
    const badge = await screen.findByText('OTLP: traces · metrics · logs (4 err)');
    expect(badge).toBeTruthy();
    const button = badge.closest('button');
    expect(button?.getAttribute('title')).toBe('OTLP export error: collector 503 Service Unavailable');
  });
});
