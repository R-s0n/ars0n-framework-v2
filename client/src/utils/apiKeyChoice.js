import { apiFetch } from './apiClient';

const newest = (keys) =>
  keys.reduce((a, b) => (a && !(new Date(b.created_at) > new Date(a.created_at)) ? a : b), null);

const keysOf = (keys, toolName) => (Array.isArray(keys) ? keys : []).filter((key) => key.tool_name === toolName);

/** The key the server's scans use for a tool: the one chosen in Settings, or the newest while none is chosen. */
export function keyInUse(keys, toolName) {
  const own = keysOf(keys, toolName);
  return own.find((key) => key.is_selected) || newest(own);
}

const has = (key, field) => String(key.key_values?.[field] ?? '').trim() !== '';

export function isUsableKey(key) {
  if (!key) return false;
  return has(key, 'api_key') && (key.tool_name !== 'Censys' || has(key, 'organization_id'));
}

/** An App ID and secret, which Censys stopped accepting in 2026. */
export function isRetiredCensysKey(key) {
  return key.tool_name === 'Censys' && has(key, 'app_id') && !has(key, 'api_key');
}

/** Makes `key` the one its tool uses and returns the list with that choice in it. */
export async function selectApiKey(keys, key) {
  await apiFetch(`/api/api/api-keys/${key.id}/select`, { method: 'PUT' });
  return keys.map((k) => (k.tool_name === key.tool_name ? { ...k, is_selected: k.id === key.id } : k));
}

/**
 * Before the server stored the choice, each browser kept its own. This moves the one of this browser to the
 * server, unless a key has been chosen there. If that fails, it stays here for the next time.
 */
export async function takeOverBrowserChoice(keys, toolName) {
  const storageKey = `selectedApiKey_${toolName}`;
  const name = localStorage.getItem(storageKey);
  if (!name) return keys;
  const own = keysOf(keys, toolName);
  const chosen = own.find((key) => key.api_key_name === name);
  let updated = keys;
  if (chosen && !own.some((key) => key.is_selected)) {
    try {
      updated = await selectApiKey(keys, chosen);
    } catch (error) {
      console.error(`[API-KEYS] Could not move the ${toolName} key choice to the server:`, error);
      return keys;
    }
  }
  localStorage.removeItem(storageKey);
  return updated;
}
