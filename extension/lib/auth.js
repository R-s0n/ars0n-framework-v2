// Extension authentication, URL transport safety, and sender-boundary helpers.

export const EXTENSION_TOKEN_KEY = 'extensionAuthToken';
export const EXTENSION_USER_KEY = 'extensionAuthUser';
export const ALLOW_INSECURE_HTTP_KEY = 'allowInsecureHttp';
export const NOT_PAIRED = 'The extension is not connected to your account yet. Open Ars0n Framework in this browser, sign in, and try again.';

export const TRUSTED_CONTROL_ACTIONS = new Set([
  'startCapture',
  'stopCapture',
  'updateSettings',
  'getTargetScope',
  'getTabTrail',
  'decideHost',
  'setDeepCapture',
  'updateFrameworkUrl',
  'startAuthRecording',
  'stopAuthRecording',
  'getAuthRecordingState',
  'pairExtension',
  'pairFromPage',
  'unpairExtension',
  'getPairingStatus',
]);

export function isLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
}

// Validates and normalizes the framework base URL.
// Loopback hosts (localhost / 127.0.0.1 / ::1) may use http:// or https://.
// Non-loopback hosts default to https:// and reject plain http:// unless allowInsecureHttp is true.
export function validateFrameworkUrl(raw, allowInsecureHttp = false) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Please enter a framework URL' };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    const bareHost = candidate.split('/')[0].split(':')[0].toLowerCase();
    candidate = (isLoopbackHost(bareHost) ? 'http://' : 'https://') + candidate;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: 'Invalid framework URL format' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Framework URL must use http:// or https://' };
  }

  if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname) && !allowInsecureHttp) {
    return {
      ok: false,
      error: 'Remote framework URLs require https:// to protect your Bearer token (enable insecure LAN override only on trusted private networks).',
    };
  }

  const normalized = parsed.origin + parsed.pathname.replace(/\/+$/, '');
  return { ok: true, url: normalized, insecureRemote: parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname) };
}

// Privileged extension control actions must ONLY come from trusted extension contexts
// (popup/options pages with !sender.tab and matching runtime ID), NEVER from web content scripts.
export function isTrustedExtensionSender(sender, runtimeId) {
  if (!sender || typeof sender !== 'object') return false;
  if (sender.tab) return false;
  if (runtimeId && sender.id && sender.id !== runtimeId) return false;
  return true;
}

export function requiresTrustedSender(action) {
  return TRUSTED_CONTROL_ACTIONS.has(String(action || ''));
}

// The framework's own page may ask for one thing: join the recording it just opened. Any other page
// that sends the same message is ignored without an answer, so it cannot find out what is installed.
export function isFrameworkPageSender(sender, runtimeId, frameworkUrl) {
  if (!sender || !sender.tab || sender.frameId !== 0 || sender.id !== runtimeId) return false;
  try {
    return new URL(sender.url).origin === new URL(frameworkUrl).origin;
  } catch {
    return false;
  }
}

// uploadRefusal sorts out an upload that was refused because of who sent it or how often. The data is
// fine, so the batch has to stay in the queue. Returns null for every other answer.
export function uploadRefusal(status) {
  if (status === 401) {
    return {
      pairAgain: true,
      retryMs: 60000,
      message: 'Pairing expired, pair again. New requests wait here and are sent after that.',
    };
  }
  if (status === 403) {
    return {
      pairAgain: true,
      retryMs: 60000,
      message: 'The paired account may not write to this target. Pair with an account that can. New requests wait here.',
    };
  }
  if (status === 429) {
    return {
      pairAgain: false,
      retryMs: 30000,
      message: 'The framework is busy. New requests wait here and are sent again shortly.',
    };
  }
  return null;
}

export function buildBearerHeaders(token, extraHeaders = {}) {
  const headers = { ...(extraHeaders || {}) };
  const clean = String(token || '').trim();
  if (clean) {
    headers.Authorization = `Bearer ${clean}`;
  }
  return headers;
}
