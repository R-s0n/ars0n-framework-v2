import { apiGet, apiPost, ApiError, notifyScanError } from './apiClient';
import * as toastModule from '../components/ui/ToastProvider';

describe('apiClient (Phase 3D)', () => {
  const origFetch = global.fetch;

  afterEach(() => {
    global.fetch = origFetch;
  });

  test('apiGet parses JSON responses and apiPost serializes JSON bodies', async () => {
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ status: 'ok' }),
    });

    const res = await apiGet('/api/healthz');
    expect(res).toEqual({ status: 'ok' });

    await apiPost('/api/test', { domain: 'example.com' });
    const [, init] = global.fetch.mock.calls[1];
    expect(init.method).toBe('POST');
    expect(init.headers['Content-Type']).toBe('application/json');
    expect(init.body).toBe(JSON.stringify({ domain: 'example.com' }));
  });

  test('apiFetch throws ApiError with server message on non-2xx responses', async () => {
    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 403,
      headers: { get: () => 'application/json' },
      json: async () => ({ error: 'forbidden', message: 'Target access denied' }),
    });

    await expect(apiGet('/api/scopetarget/123')).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      message: 'Target access denied',
    });
  });

  test('notifyScanError surfaces failures via showToast', () => {
    const spy = vi.spyOn(toastModule, 'showToast').mockImplementation(() => {});
    notifyScanError('Subfinder', new ApiError('Rate limit reached', 429));
    expect(spy).toHaveBeenCalledWith({
      title: "Subfinder didn't start",
      message: 'Rate limit reached',
      variant: 'danger',
      duration: 0,
    });
    spy.mockRestore();
  });
});
