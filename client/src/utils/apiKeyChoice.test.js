import { beforeEach, describe, expect, test } from 'vitest';
import { chooseApiKey } from './apiKeyChoice';

const key = (tool, name, values, day = 1) => ({
  tool_name: tool, api_key_name: name, key_values: values, created_at: `2026-12-0${day}T10:00:00Z`,
});

describe('chooseApiKey', () => {
  beforeEach(() => localStorage.clear());

  test('a new browser uses the newest key of the tool and remembers it', () => {
    const keys = [
      key('GitHub', 'old', { api_key: '****' }, 1), key('GitHub', 'new', { api_key: '****' }, 3),
      key('Shodan', 'other', { api_key: '****' }, 5),
    ];
    expect(chooseApiKey(keys, 'GitHub').api_key_name).toBe('new');
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBe('new');
  });

  test('a stored choice wins, unless that key is gone', () => {
    const keys = [key('GitHub', 'one', { api_key: '****' }, 1), key('GitHub', 'two', { api_key: '****' }, 2)];
    localStorage.setItem('selectedApiKey_GitHub', 'one');
    expect(chooseApiKey(keys, 'GitHub').api_key_name).toBe('one');
    expect(chooseApiKey(keys.slice(1), 'GitHub').api_key_name).toBe('two');
    expect(chooseApiKey([], 'GitHub')).toBeNull();
    expect(localStorage.getItem('selectedApiKey_GitHub')).toBeNull();
  });

  test('a key with an empty value is not usable, and Censys needs both values', () => {
    expect(chooseApiKey([key('Shodan', 'empty', { api_key: ' ' })], 'Shodan')).toBeNull();
    expect(chooseApiKey([key('Censys', 'half', { app_id: 'x', app_secret: '' })], 'Censys')).toBeNull();
    expect(chooseApiKey([key('Censys', 'full', { app_id: 'x', app_secret: 'y' })], 'Censys')).not.toBeNull();
  });
});
