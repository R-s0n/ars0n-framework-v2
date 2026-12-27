// Shared auth fetch interceptor, CSRF cookie/header synchronization, and WebAuthn helpers.

let originalFetch = null;
let installed = false;
let currentCsrfToken = '';
let onUnauthorizedCallback = null;
let onDatabaseDownCallback = null;

export const DATABASE_DOWN_TEXT = 'The database is not answering. Try again in a moment.';

const PUBLIC_AUTH_PATHS = [
  '/api/auth/status',
  '/api/auth/setup',
  '/api/auth/login',
  '/api/auth/accept-invite',
  '/api/auth/extension/exchange',
  '/api/auth/webauthn/login/begin',
  '/api/auth/webauthn/login/finish',
];

export function setCSRFToken(token) {
  if (typeof token === 'string' && token.trim() !== '') {
    currentCsrfToken = token.trim();
  }
}

export function clearCSRFToken() {
  currentCsrfToken = '';
}

export function readCSRFCookie() {
  if (typeof document === 'undefined' || !document.cookie) return '';
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith('ars0n_csrf=')) {
      return decodeURIComponent(trimmed.slice('ars0n_csrf='.length));
    }
  }
  return '';
}

export function getCSRFToken() {
  return currentCsrfToken || readCSRFCookie();
}

function resolveRequestPath(input) {
  try {
    if (typeof input === 'string') {
      if (input.startsWith('/')) return input;
      const u = new URL(input, window.location.origin);
      if (u.origin === window.location.origin) return u.pathname;
      return null;
    }
    if (input && typeof input.url === 'string') {
      const u = new URL(input.url, window.location.origin);
      if (u.origin === window.location.origin) return u.pathname;
    }
  } catch {
    return null;
  }
  return null;
}

function isMutatingRequest(method, path) {
  const m = String(method || 'GET').toUpperCase();
  if (m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE') return true;
  if (
    typeof path === 'string' &&
    (path.startsWith('/api/consolidate-subdomains/') ||
      path.startsWith('/api/consolidate-company-domains/') ||
      path.startsWith('/api/consolidate-network-ranges/'))
  ) {
    return true;
  }
  return false;
}

function isPublicAuthPath(path) {
  if (!path) return false;
  return PUBLIC_AUTH_PATHS.some((p) => path === p || path.startsWith(p + '?'));
}

// Only the api's own sign-in check ends the session. A 401 with another code is about something else,
// such as a key for an outside service, and signing out would throw away unsaved work.
async function saysSignedOut(response) {
  const code = await errorCode(response);
  return code === 'unauthorized' || code === 'unauthenticated';
}

async function errorCode(response) {
  try {
    return (await response.clone().json())?.error;
  } catch {
    return undefined;
  }
}

export function installAuthFetchInterceptor({ onUnauthorized, onDatabaseDown } = {}) {
  onUnauthorizedCallback = typeof onUnauthorized === 'function' ? onUnauthorized : null;
  onDatabaseDownCallback = typeof onDatabaseDown === 'function' ? onDatabaseDown : null;
  if (installed || typeof window === 'undefined' || typeof window.fetch !== 'function') {
    return;
  }
  originalFetch = window.fetch.bind(window);
  installed = true;

  window.fetch = async function ars0nAuthFetch(input, init) {
    const path = resolveRequestPath(input);
    const isSameOriginApi = typeof path === 'string' && path.startsWith('/api');

    if (!isSameOriginApi) {
      return originalFetch(input, init);
    }

    const nextInit = { ...(init || {}) };
    if (!nextInit.credentials) {
      nextInit.credentials = 'include';
    }

    const method = nextInit.method || (input && typeof input === 'object' && input.method) || 'GET';
    if (isMutatingRequest(method, path)) {
      const token = getCSRFToken();
      if (token) {
        const headers = new Headers(
          nextInit.headers || (input && typeof input === 'object' && input.headers) || undefined
        );
        if (!headers.has('X-CSRF-Token')) {
          headers.set('X-CSRF-Token', token);
        }
        nextInit.headers = headers;
      }
    }

    const response = await originalFetch(input, nextInit);

    const refreshedCsrf = response && response.headers && response.headers.get('X-CSRF-Token');
    if (refreshedCsrf) {
      setCSRFToken(refreshedCsrf);
    }

    if (response && response.status === 401 && !isPublicAuthPath(path)) {
      if (typeof onUnauthorizedCallback === 'function' && (await saysSignedOut(response))) {
        onUnauthorizedCallback();
      }
    }

    if (response && response.status === 503 && onDatabaseDownCallback) {
      if ((await errorCode(response)) === 'database_unavailable') {
        onDatabaseDownCallback();
      }
    }

    return response;
  };
}

export function uninstallAuthFetchInterceptor() {
  if (!installed || typeof window === 'undefined') return;
  if (originalFetch) {
    window.fetch = originalFetch;
  }
  originalFetch = null;
  installed = false;
  onUnauthorizedCallback = null;
  onDatabaseDownCallback = null;
}

// --- WebAuthn / Passkey Helpers ---

// A passkey belongs to a hostname, and browsers refuse to make one for an IP address.
function isIPAddressHost() {
  const host = typeof window === 'undefined' ? '' : window.location.hostname;
  return /^\d+(\.\d+){3}$/.test(host) || host.includes(':');
}

// passkeyBlocker says why passkeys do not work on this page, or returns '' when they do.
export function passkeyBlocker() {
  if (isIPAddressHost()) {
    const { hostname, port } = window.location;
    return hostname.startsWith('127.') || hostname === '[::1]'
      ? `Passkeys need a hostname. Open http://localhost${port ? `:${port}` : ''} instead.`
      : 'Passkeys need a hostname. Open the framework by its name instead of its IP address.';
  }
  return isWebAuthnSupported() ? '' : 'Passkeys need HTTPS or localhost, and a browser that supports them.';
}

export function isWebAuthnSupported() {
  return (
    typeof window !== 'undefined' &&
    !isIPAddressHost() &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials) &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  );
}

export function base64UrlToBuffer(b64url) {
  const padded = String(b64url || '')
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(String(b64url || '').length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

export function bufferToBase64Url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export async function registerPasskey(label) {
  if (!isWebAuthnSupported()) {
    throw new Error(passkeyBlocker());
  }
  const beginRes = await fetch('/api/auth/webauthn/register/begin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  const beginData = await beginRes.json().catch(() => ({}));
  if (!beginRes.ok || !beginData.publicKey) {
    throw new Error(beginData.message || 'Failed starting passkey registration');
  }

  const pk = beginData.publicKey;
  const creationOptions = {
    publicKey: {
      ...pk,
      challenge: base64UrlToBuffer(pk.challenge),
      user: {
        ...pk.user,
        id: base64UrlToBuffer(pk.user.id),
      },
      excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
        ...c,
        id: base64UrlToBuffer(c.id),
      })),
    },
  };

  const cred = await navigator.credentials.create(creationOptions);
  if (!cred || !cred.response) {
    throw new Error('Passkey creation was cancelled');
  }

  const transports =
    typeof cred.response.getTransports === 'function' ? cred.response.getTransports() : [];

  const finishRes = await fetch('/api/auth/webauthn/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      label: (label || '').trim() || 'Passkey',
      clientDataJSON: bufferToBase64Url(cred.response.clientDataJSON),
      attestationObject: bufferToBase64Url(cred.response.attestationObject),
      transports,
    }),
  });
  const finishData = await finishRes.json().catch(() => ({}));
  if (!finishRes.ok) {
    throw new Error(finishData.message || 'Failed completing passkey registration');
  }
  return finishData;
}

export async function loginWithPasskey(email = '') {
  if (!isWebAuthnSupported()) {
    throw new Error(passkeyBlocker());
  }
  const beginRes = await fetch('/api/auth/webauthn/login/begin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: (email || '').trim() }),
  });
  const beginData = await beginRes.json().catch(() => ({}));
  if (!beginRes.ok || !beginData.publicKey) {
    throw new Error(beginData.message || 'Failed starting passkey sign-in');
  }

  const pk = beginData.publicKey;
  const requestOptions = {
    publicKey: {
      ...pk,
      challenge: base64UrlToBuffer(pk.challenge),
      allowCredentials: (pk.allowCredentials || []).map((c) => ({
        ...c,
        id: base64UrlToBuffer(c.id),
      })),
    },
  };

  const assertion = await navigator.credentials.get(requestOptions);
  if (!assertion || !assertion.response) {
    throw new Error('Passkey sign-in was cancelled');
  }

  const finishRes = await fetch('/api/auth/webauthn/login/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      credentialId: bufferToBase64Url(assertion.rawId),
      clientDataJSON: bufferToBase64Url(assertion.response.clientDataJSON),
      authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
      signature: bufferToBase64Url(assertion.response.signature),
    }),
  });
  const finishData = await finishRes.json().catch(() => ({}));
  if (!finishRes.ok) {
    throw new Error(finishData.message || 'Passkey sign-in failed');
  }
  if (finishData.csrf_token) {
    setCSRFToken(finishData.csrf_token);
  }
  return finishData;
}
