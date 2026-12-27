import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { isRetiredCensysKey, isUsableKey, keyInUse, takeOverBrowserChoice } from './apiKeyChoice';

const key = (tool, name, day = 1, rest = {}) => ({
  id: `${tool}-${name}`, tool_name: tool, api_key_name: name, key_values: { api_key: '****' },
  created_at: `2026-12-0${day}T10:00:00Z`, is_selected: false, ...rest,
});
const github = [key('GitHub', 'old', 1), key('GitHub', 'new', 3), key('Shodan', 'other', 5)];

describe('the key a tool uses', () => {
  let answer;
  beforeEach(() => {
    localStorage.clear();
    answer = { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => answer);
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => vi.restoreAllMocks());

  test('is the selected one, or the newest while none is selected', () => {
    expect(keyInUse(github, 'GitHub').api_key_name).toBe('new');
    expect(keyInUse([key('GitHub', 'old', 1, { is_selected: true }), ...github.slice(1)], 'GitHub').api_key_name).toBe('old');
    expect(keyInUse(github, 'Censys')).toBeNull();
    expect(keyInUse(null, 'GitHub')).toBeNull();
  });

  test('needs a value, and Censys needs both', () => {
    expect(isUsableKey(null)).toBe(false);
    expect(isUsableKey(key('Shodan', 'empty', 1, { key_values: { api_key: ' ' } }))).toBe(false);
    expect(isUsableKey(key('Censys', 'half', 1, { key_values: { api_key: 'x', organization_id: '' } }))).toBe(false);
    expect(isUsableKey(key('Censys', 'full', 1, { key_values: { api_key: 'x', organization_id: 'y' } }))).toBe(true);
  });

  test('is not an App ID and secret of Censys', () => {
    const old = key('Censys', 'old', 1, { key_values: { app_id: 'x', app_secret: 'y' } });
    expect(isUsableKey(old)).toBe(false);
    expect(isRetiredCensysKey(old)).toBe(true);
    expect(isRetiredCensysKey(key('Censys', 'new', 1, { key_values: { api_key: 'x', app_id: '' } }))).toBe(false);
    expect(isRetiredCensysKey(github[0])).toBe(false);
  });

  test('a choice of this browser moves to the server once', async () => {
    localStorage.setItem('selectedApiKey_GitHub', 'old');
    const updated = await takeOverBrowserChoice(github, 'GitHub');
    expect(fetch).toHaveBeenCalledWith('/api/api/api-keys/GitHub-old/select', expect.objectContaining({ method: 'PUT' }));
    expect(keyInUse(updated, 'GitHub').api_key_name).toBe('old');
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBeNull();
    await takeOverBrowserChoice(updated, 'GitHub');
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  test('a choice on the server wins over the one of this browser', async () => {
    localStorage.setItem('selectedApiKey_GitHub', 'old');
    const keys = [github[0], { ...github[1], is_selected: true }];
    expect(await takeOverBrowserChoice(keys, 'GitHub')).toBe(keys);
    expect(fetch).not.toHaveBeenCalled();
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBeNull();
  });

  test('a choice that could not be moved is kept for the next time', async () => {
    localStorage.setItem('selectedApiKey_GitHub', 'old');
    answer = { ok: false, status: 502, headers: { get: () => 'text/plain' }, text: async () => 'bad gateway' };
    expect(await takeOverBrowserChoice(github, 'GitHub')).toBe(github);
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBe('old');
  });
});
