import { showToast } from '../components/ui/ToastProvider';
import { TOOL_NAMES } from '../data/toolNames';

export class ApiError extends Error {
  constructor(message, status, body = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

export async function apiFetch(url, options = {}) {
  const { timeoutMs = 30000, headers = {}, body, ...rest } = options;
  const finalHeaders = { ...headers };
  let finalBody = body;
  if (body !== undefined && body !== null && typeof body === 'object' && !(body instanceof FormData)) {
    if (!finalHeaders['Content-Type']) {
      finalHeaders['Content-Type'] = 'application/json';
    }
    finalBody = JSON.stringify(body);
  }
  const signal =
    rest.signal || (timeoutMs > 0 && typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(timeoutMs)
      : undefined);

  const response = await fetch(url, {
    ...rest,
    headers: finalHeaders,
    body: finalBody,
    ...(signal ? { signal } : null),
  });

  const contentType = response.headers?.get?.('content-type') || '';
  const isJson = contentType.includes('application/json');

  if (!response.ok) {
    let errBody = null;
    let message = `Request failed (HTTP ${response.status})`;
    try {
      if (isJson) {
        errBody = await response.json();
        message = errBody?.message || errBody?.error || message;
      } else {
        const text = (await response.text()).trim();
        if (text) message = text.slice(0, 240);
      }
    } catch {
      // Keep default HTTP status message.
    }
    throw new ApiError(message, response.status, errBody);
  }

  if (response.status === 204) return null;
  if (isJson) return response.json();
  return response.text();
}

export const apiGet = (url, options = {}) => apiFetch(url, { ...options, method: 'GET' });
export const apiPost = (url, body, options = {}) => apiFetch(url, { ...options, method: 'POST', body });
export const apiDelete = (url, options = {}) => apiFetch(url, { ...options, method: 'DELETE' });

const startErrorListeners = new Set();

/** Calls listener(toolKey, error, targetId) for every refused start. Returns the unsubscribe function. */
export function onScanStartError(listener) {
  startErrorListeners.add(listener);
  return () => startErrorListeners.delete(listener);
}

/**
 * Surfaces scan initiation / API errors consistently via the global toast stack, and tells the card of the
 * tool. Resolves tool keys through TOOL_NAMES so display names stay canonical (BUILD-SPEC 2.13).
 */
export function notifyScanError(toolKey, error, targetId = null) {
  startErrorListeners.forEach((listener) => listener(toolKey, error, targetId));
  const display = TOOL_NAMES[toolKey]?.name || toolKey || 'Scan';
  const raw = error?.message || String(error || 'Unknown error');
  const clean = raw.length > 220 ? `${raw.slice(0, 217)}...` : raw;
  showToast({
    title: `${display} didn't start`,
    message: clean,
    variant: 'danger',
  });
}
