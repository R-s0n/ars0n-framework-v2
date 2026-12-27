const storageKey = (toolName) => `selectedApiKey_${toolName}`;

function isUsableKey(key) {
  const fields = key.tool_name === 'Censys' ? ['app_id', 'app_secret'] : ['api_key'];
  return fields.every((field) => String(key.key_values?.[field] ?? '').trim() !== '');
}

/**
 * The key a tool uses, or null when the server has no usable one. The choice is stored per browser, so in
 * a new browser it falls back to the newest key, which is also the one the server's scans read.
 */
export function chooseApiKey(keys, toolName) {
  const usable = (Array.isArray(keys) ? keys : []).filter((key) => key.tool_name === toolName && isUsableKey(key));
  const stored = localStorage.getItem(storageKey(toolName));
  const chosen = usable.find((key) => key.api_key_name === stored)
    || usable.sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))[0]
    || null;
  if (chosen) localStorage.setItem(storageKey(toolName), chosen.api_key_name);
  else localStorage.removeItem(storageKey(toolName));
  return chosen;
}
