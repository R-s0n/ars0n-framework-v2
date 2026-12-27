import { describe, test, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest';
import { TOOL_NAMES } from '../data/toolNames';
import { onScanStartError } from './apiClient';
import * as toasts from '../components/ui/ToastProvider';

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
    vi.spyOn(toasts, 'showToast').mockImplementation(() => {});
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      headers: { get: () => null },
      json: async () => ({}),
      text: async () => 'Another scan of this target is running.',
    });
  });

  afterEach(() => vi.restoreAllMocks());

  test.each(helpers)('%s answers false after a refused start, says why and keeps the last scan', async (name, start) => {
    const type = /Company|AmassIntel/.test(name) ? 'Company' : 'Wildcard';
    const target = { id: 't-1', type, scope_target: '*.example.com' };
    const rest = Array.from({ length: start.length + 4 }, () => vi.fn());
    // These two take the domains to scan as their second argument.
    if (/(AmassEnum|Katana)Company/.test(name)) rest[0] = ['example.com'];
    const refused = vi.fn();
    onTestFinished(onScanStartError(refused));
    expect(await start(target, ...rest)).toBe(false);
    expect(fetch).toHaveBeenCalled();
    expect(refused).toHaveBeenCalledTimes(1);
    const [toolKey, , targetId] = refused.mock.calls[0];
    expect(TOOL_NAMES).toHaveProperty([toolKey]);
    expect(targetId).toBe('t-1');
    expect(toasts.showToast).toHaveBeenCalledWith(expect.objectContaining({
      title: expect.stringMatching(/didn't start$/),
      message: 'Another scan of this target is running.',
    }));
    // Nothing but the running flag, or the reason itself, is written: null or an empty list would clear the card.
    const written = rest.filter((arg) => vi.isMockFunction(arg)).flatMap((setter) => setter.mock.calls.map(([value]) => value));
    expect(written.filter((value) => typeof value !== 'boolean' && value !== 'Another scan of this target is running.')).toEqual([]);
    // Two people can each hold a target with the same name, so a run that names a domain or a
    // company also names the target it belongs to.
    const body = JSON.parse(fetch.mock.calls[0][1]?.body || '{}');
    if (body.fqdn || body.company_name) expect(body.scope_target_id).toBe('t-1');
  });

  // Two targets can share one URL, so the id has to say which one is scanned.
  const urlHelpers = helpers.filter(([name]) =>
    /initiate(GAUURL|GoSpiderURL|KatanaURL|LinkFinderURL|WaybackURLs)Scan /.test(name)
  );
  test('all five URL scans are covered below', () => expect(new Set(urlHelpers.map(([, fn]) => fn)).size).toBe(5));
  test.each(urlHelpers)('%s names the target by id', async (_name, start) => {
    const target = { id: 't-2', type: 'URL', scope_target: 'https://app.example.com' };
    await start(target, ...Array.from({ length: start.length + 4 }, () => vi.fn()));
    const sent = JSON.parse(fetch.mock.calls[0][1].body);
    expect(sent).toEqual({ scope_target_id: 't-2', url: 'https://app.example.com' });
  });
});
