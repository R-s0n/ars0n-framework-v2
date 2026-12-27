// Sends requests through the saved Burp Suite proxy, and reads the list of URLs a person typed.

const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

// Splits on line breaks, and on a comma only where it cannot be a part of a URL: in front of a new
// http:// or https://, in front of white space, or after a bare host name.
function splitUrls(text) {
  return String(text || '').split(/[\r\n]+/)
    .flatMap((line) => line.split(/,(?=\s|https?:\/\/)/i))
    .flatMap((part) => {
      const hosts = [];
      let rest = part.trim();
      for (let bare = /^([^/?#,]*),(.*)$/.exec(rest); bare; bare = /^([^/?#,]*),(.*)$/.exec(rest)) {
        hosts.push(bare[1]);
        rest = bare[2].trim();
      }
      return [...hosts, rest];
    })
    .map((part) => part.trim())
    .filter(Boolean);
}

function isWebUrl(url) {
  try {
    return !/\s/.test(url) && /^https?:$/.test(new URL(url).protocol);
  } catch {
    return false;
  }
}

/**
 * The URLs in a typed list, each one as it was typed. `protocol` ('https', 'http' or 'Both') is put in
 * front of the entries that have none.
 */
export function parseUrlList(text, protocol = 'https') {
  const urls = new Set();
  const invalid = [];
  const prefixes = protocol === 'Both' ? ['https', 'http'] : [protocol];
  splitUrls(text).forEach((entry) => {
    const all = SCHEME.test(entry) ? [entry] : prefixes.map((p) => `${p}://${entry}`);
    if (all.every(isWebUrl)) all.forEach((url) => urls.add(url));
    else invalid.push(entry);
  });
  return { urls: [...urls], invalid };
}

async function post(path, payload) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let data = {};
  try { data = JSON.parse(text) || {}; } catch { /* a plain text answer */ }
  return { ok: res.ok, data, reason: data.message || data.error || text || `HTTP ${res.status}` };
}

/**
 * Sends URLs through Burp. Says how many got an answer and why the others did not. With a target, the ones
 * out of its scope are left out and counted as `leftOut`.
 */
export async function sendUrlsToBurp(urls, scopeTargetId) {
  try {
    const { ok, data, reason } = await post('/api/burpsuite/populate', { urls, scope_target_id: scopeTargetId });
    const result = data.result || data;
    if (ok || result.attempted > 0) {
      const sent = result.succeeded || 0;
      const leftOut = data.out_of_scope || 0;
      return { sent, failed: urls.length - leftOut - sent, errors: result.errors || [], ...(leftOut ? { leftOut } : {}) };
    }
    return { sent: 0, failed: urls.length, errors: [reason] };
  } catch (err) {
    return { sent: 0, failed: urls.length, errors: [err.message] };
  }
}

/** Sends one built request ({ method, url, headers, body }) through Burp. */
export async function sendRequestToBurp(request) {
  try {
    const { ok, reason } = await post('/api/api-populator/process', request);
    return ok ? { sent: 1, failed: 0, errors: [] } : { sent: 0, failed: 1, errors: [reason] };
  } catch (err) {
    return { sent: 0, failed: 1, errors: [err.message] };
  }
}
