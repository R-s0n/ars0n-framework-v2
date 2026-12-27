import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';

// Every start helper answers false after a refused start; useScanActions then frees the card at once.
// The IP/Port helper throws instead, and its caller in App.js answers false.
const helpers = Object.entries(import.meta.glob('./initiate*.js', { eager: true }))
  .filter(([path]) => !path.endsWith('.test.js') && !path.includes('initiateIPPortScan'))
  .flatMap(([path, mod]) =>
    Object.entries(mod)
      .filter(([name]) => name === 'default' || name.startsWith('initiate'))
      .map(([name, fn]) => [`${path.slice(2, -3)} ${name}`, fn])
  );

describe('scan start helpers', () => {
  beforeEach(() => {
    ['log', 'warn', 'error'].forEach((k) => vi.spyOn(console, k).mockImplementation(() => {}));
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      headers: { get: () => null },
      json: async () => ({}),
      text: async () => 'refused',
    });
  });

  afterEach(() => vi.restoreAllMocks());

  test.each(helpers)('%s answers false after a refused start', async (name, start) => {
    const type = /Company|AmassIntel/.test(name) ? 'Company' : 'Wildcard';
    const target = { id: 't-1', type, scope_target: '*.example.com' };
    const rest = Array.from({ length: start.length + 4 }, () => vi.fn());
    // These two take the domains to scan as their second argument.
    if (/(AmassEnum|Katana)Company/.test(name)) rest[0] = ['example.com'];
    expect(await start(target, ...rest)).toBe(false);
    expect(fetch).toHaveBeenCalled();
    // Two people can each hold a target for the same domain, so a run that names a domain also
    // names the target it belongs to.
    const body = JSON.parse(fetch.mock.calls[0][1]?.body || '{}');
    if (body.fqdn) expect(body.scope_target_id).toBe('t-1');
  });
});
