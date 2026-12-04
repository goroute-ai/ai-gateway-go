import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { apiFetch, setCsrfToken, setDeprecatedKeyHandler } from './client';

function jsonResponse(body: unknown, init: { status?: number; headers?: Record<string, string> } = {}) {
  return {
    ok: (init.status ?? 200) < 400,
    status: init.status ?? 200,
    statusText: 'OK',
    headers: new Headers(init.headers),
    json: async () => body,
  } as unknown as Response;
}

function fetchMock(response: Response) {
  const mock = vi.fn().mockResolvedValue(response);
  vi.stubGlobal('fetch', mock);
  return mock;
}

beforeEach(() => {
  setCsrfToken(null);
  setDeprecatedKeyHandler(null);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('apiFetch', () => {
  it('echoes the CSRF token on cookie-authenticated mutations', async () => {
    setCsrfToken('csrf-123');
    const fetch = fetchMock(jsonResponse({ ok: true }));

    await apiFetch('/admin/v1/organizations', { method: 'POST', body: '{}' });

    const headers = fetch.mock.calls[0][1].headers as Headers;
    expect(headers.get('X-CSRF-Token')).toBe('csrf-123');
    expect(headers.get('Content-Type')).toBe('application/json');
  });

  it('does not attach CSRF tokens to reads or admin-key requests', async () => {
    setCsrfToken('csrf-123');
    const fetch = fetchMock(jsonResponse({ ok: true }));

    await apiFetch('/admin/v1/organizations');
    await apiFetch('/admin/v1/organizations', { method: 'POST', body: '{}' }, 'admin-key');

    const readHeaders = fetch.mock.calls[0][1].headers as Headers;
    const keyHeaders = fetch.mock.calls[1][1].headers as Headers;
    expect(readHeaders.get('X-CSRF-Token')).toBeNull();
    expect(keyHeaders.get('X-CSRF-Token')).toBeNull();
    expect(keyHeaders.get('Authorization')).toBe('Bearer admin-key');
  });

  it('reports deprecated keys to the registered handler', async () => {
    const handler = vi.fn();
    setDeprecatedKeyHandler(handler);
    fetchMock(
      jsonResponse(
        { ok: true },
        {
          headers: {
            'X-Gateway-Key-Deprecated': 'true',
            'X-Gateway-Key-Revoke-At': '2026-12-31',
          },
        }
      )
    );

    await apiFetch('/admin/v1/keys');

    expect(handler).toHaveBeenCalledWith('2026-12-31');
  });

  it('throws a typed error with status and code on failure', async () => {
    fetchMock(
      jsonResponse(
        { error: { message: 'forbidden', code: 'denied' } },
        { status: 403 }
      )
    );

    await expect(apiFetch('/admin/v1/organizations')).rejects.toMatchObject({
      message: 'forbidden',
      status: 403,
      code: 'denied',
    });
  });

  it('returns an empty object for 204 responses', async () => {
    fetchMock(jsonResponse(null, { status: 204 }));

    await expect(apiFetch('/admin/v1/organizations/abc', { method: 'DELETE' })).resolves.toEqual({});
  });
});
