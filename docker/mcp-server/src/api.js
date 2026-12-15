const { isSafeApiPath, getCurrentPrincipal } = require('./security');

const API_BASE = process.env.API_URL || 'http://api:8443';
const API_TIMEOUT_MS = (() => {
  const n = Number(process.env.MCP_API_TIMEOUT_MS);
  return Number.isInteger(n) && n >= 1000 ? n : 60000;
})();

function getAuthHeaders(extra = {}) {
  const headers = { ...(extra || {}) };
  const principal = getCurrentPrincipal();
  const bearer =
    (principal && principal.rawBearer) ||
    String(process.env.MCP_API_BEARER_TOKEN || '').trim();
  if (bearer && !headers.Authorization && !headers.authorization) {
    headers.Authorization = `Bearer ${bearer}`;
  }
  return headers;
}

function assertSafePath(path) {
  if (!isSafeApiPath(path)) {
    throw new Error(`Unsafe API path rejected: ${String(path)}`);
  }
}

function timeoutSignal(ms) {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return AbortSignal.timeout(ms || API_TIMEOUT_MS);
  }
  return undefined;
}

// Parse a response body tolerantly: some Go handlers return an empty body or a plain-text message
// (e.g. after a successful POST/PUT/DELETE). Blindly calling res.json() on those throws
// "Unexpected end of JSON input", so we read the text and only JSON.parse when there's content.
async function parseBody(res) {
  const text = await res.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { message: text };
  }
}

async function apiGet(path) {
  assertSafePath(path);
  const res = await fetch(`${API_BASE}${path}`, {
    headers: getAuthHeaders(),
    signal: timeoutSignal(API_TIMEOUT_MS),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API GET ${path} failed (${res.status}): ${text}`);
  }
  return parseBody(res);
}

async function apiPost(path, body = {}) {
  assertSafePath(path);
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
    signal: timeoutSignal(API_TIMEOUT_MS),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API POST ${path} failed (${res.status}): ${text}`);
  }
  return parseBody(res);
}

async function apiPut(path, body = {}) {
  assertSafePath(path);
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'PUT',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
    signal: timeoutSignal(API_TIMEOUT_MS),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API PUT ${path} failed (${res.status}): ${text}`);
  }
  return parseBody(res);
}

async function apiPatch(path, body = {}) {
  assertSafePath(path);
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'PATCH',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
    signal: timeoutSignal(API_TIMEOUT_MS),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API PATCH ${path} failed (${res.status}): ${text}`);
  }
  return parseBody(res);
}

async function apiDelete(path) {
  assertSafePath(path);
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
    signal: timeoutSignal(API_TIMEOUT_MS),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API DELETE ${path} failed (${res.status}): ${text}`);
  }
  return parseBody(res);
}

module.exports = {
  apiGet,
  apiPost,
  apiPut,
  apiPatch,
  apiDelete,
  getAuthHeaders,
  timeoutSignal,
  API_TIMEOUT_MS,
};
