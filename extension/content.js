// Isolated-world content script. Three jobs:
//
//   1. Relay between the MAIN-world page hook (injected.js) and the service worker. The hook has no
//      chrome.* access, so every capture it produces comes through here.
//   2. Hold a long-lived port to the worker and ping it. Port activity resets the MV3 idle timer,
//      which is what actually keeps the worker (and therefore the capture session) alive while the
//      user browses.
//   3. Draw the RECORDING overlay, driven by state pushed from the worker rather than a storage
//      flag, so it cannot keep claiming to record after the session has died.

const CHANNEL = '__ars0n_capture__';
const CONTROL = '__ars0n_control__';
const HANDSHAKE = '__ars0n_port_init__';

const KEEPALIVE_PING_MS = 20000;
// Chrome force-disconnects a port after five minutes, so reconnect comfortably inside that window.
const PORT_RECONNECT_MS = 240000;

// Only the top frame holds the keepalive port and draws the overlay. Subframes still relay their
// captures, but over sendMessage: a page with twenty iframes must not open twenty ports each
// pinging every twenty seconds.
const IS_TOP_FRAME = window.top === window;

let recordingIndicator = null;
let recordingBadgeEl = null;
let recordingLabelEl = null;
let keepalivePort = null;
let pingTimer = null;
let reconnectTimer = null;
let lastConfig = null;
let lastState = null;
let keepaliveReconnectTimeout = null;

/* ------------------------------------------------------------------ private MessageChannel bridge */

// Create a private MessageChannel per document so page scripts cannot snoop on captured bodies,
// read scope configuration, or forge capture records via window.postMessage.
const pageChannel = typeof MessageChannel === 'function' ? new MessageChannel() : null;
const bridgePort = pageChannel ? pageChannel.port1 : null;
let handshakeSent = false;

function relayCapturedRecord(record) {
  if (!record) return;
  if (keepalivePort) {
    try {
      keepalivePort.postMessage({ action: 'hookCapture', record });
      return;
    } catch (error) {
      keepalivePort = null;
    }
  }
  try {
    chrome.runtime.sendMessage({ action: 'hookCapture', record }).catch(() => {});
  } catch (error) {
    /* extension context invalidated */
  }
}

if (bridgePort) {
  bridgePort.onmessage = (event) => {
    const data = event && event.data;
    if (!data || data.__ars0n !== CHANNEL || !data.record) return;
    relayCapturedRecord(data.record);
  };
  bridgePort.start();
}

function safeTargetOrigin() {
  try {
    if (window.location && window.location.origin && window.location.origin !== 'null') {
      return window.location.origin;
    }
  } catch {
    /* opaque origin */
  }
  return '*';
}

function establishPageBridge(initialConfig) {
  if (!pageChannel || handshakeSent) return;
  handshakeSent = true;
  let nonce = '';
  try {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    nonce = Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    nonce = String(Math.random()).slice(2);
  }
  try {
    window.postMessage(
      { __ars0n: HANDSHAKE, nonce, config: initialConfig || lastConfig || null },
      safeTargetOrigin(),
      [pageChannel.port2]
    );
  } catch (error) {
    handshakeSent = false;
  }
}

function sendConfigToPage(config) {
  if (!config) return;
  lastConfig = config;
  if (!handshakeSent) {
    establishPageBridge(config);
  }
  if (bridgePort) {
    try {
      bridgePort.postMessage({ __ars0n: CONTROL, config });
    } catch (error) {
      /* ignore */
    }
  }
}

async function requestConfig() {
  try {
    const response = await chrome.runtime.sendMessage({ action: 'getHookConfig' });
    if (response && response.success) sendConfigToPage(response.config);
  } catch (error) {
    /* worker asleep or context invalidated; the port ping will retry */
  }
}

/* ------------------------------------------------------------------ indicator */

function createRecordingIndicator() {
  if (recordingIndicator) return;
  // At document_start the root element may not exist yet; renderState is re-run on DOMContentLoaded.
  if (!document.documentElement) return;

  recordingIndicator = document.createElement('div');
  recordingIndicator.id = 'ars0n-recording-indicator';
  const root = typeof recordingIndicator.attachShadow === 'function'
    ? recordingIndicator.attachShadow({ mode: 'closed' })
    : recordingIndicator;

  const style = document.createElement('style');
  style.textContent = `
    .frame {
      position: fixed;
      inset: 0;
      border: 4px solid #dc3545;
      pointer-events: none;
      z-index: 2147483647;
      box-shadow: inset 0 0 20px rgba(220, 53, 69, 0.3);
    }
    .badge {
      position: fixed;
      top: 10px;
      right: 10px;
      background: linear-gradient(135deg, #dc3545 0%, #c82333 100%);
      color: #fff;
      padding: 12px 16px;
      border-radius: 8px;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      font-size: 13px;
      font-weight: 600;
      z-index: 2147483647;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
      pointer-events: none;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .dot {
      width: 8px;
      height: 8px;
      background: #fff;
      border-radius: 50%;
      animation: ars0n-pulse 2s ease-in-out infinite;
    }
    .count {
      margin-left: 8px;
      padding-left: 8px;
      border-left: 1px solid rgba(255, 255, 255, 0.3);
    }
    @keyframes ars0n-pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.3; }
    }
    @media (prefers-reduced-motion: reduce) {
      .dot { animation: none; }
    }
  `;

  const frame = document.createElement('div');
  frame.className = 'frame';

  const badge = document.createElement('div');
  badge.className = 'badge';
  const dot = document.createElement('div');
  dot.className = 'dot';
  recordingLabelEl = document.createElement('span');
  recordingLabelEl.textContent = 'RECORDING';
  recordingBadgeEl = document.createElement('span');
  recordingBadgeEl.className = 'count';
  recordingBadgeEl.textContent = '0 endpoints';

  badge.appendChild(dot);
  badge.appendChild(recordingLabelEl);
  badge.appendChild(recordingBadgeEl);
  root.appendChild(style);
  root.appendChild(frame);
  root.appendChild(badge);

  document.documentElement.appendChild(recordingIndicator);
}

function removeRecordingIndicator() {
  if (recordingIndicator) {
    recordingIndicator.remove();
    recordingIndicator = null;
    recordingBadgeEl = null;
    recordingLabelEl = null;
  }
}

function isKeepaliveNeeded() {
  return Boolean((lastState && lastState.active) || (lastConfig && lastConfig.active));
}

function disconnectKeepalive() {
  clearTimeout(keepaliveReconnectTimeout);
  keepaliveReconnectTimeout = null;
  clearInterval(pingTimer);
  pingTimer = null;
  clearInterval(reconnectTimer);
  reconnectTimer = null;
  if (keepalivePort) {
    const port = keepalivePort;
    keepalivePort = null;
    try {
      port.disconnect();
    } catch (error) {
      /* already gone */
    }
  }
}

function syncKeepalive() {
  if (!IS_TOP_FRAME) return;
  if (isKeepaliveNeeded()) {
    if (!keepalivePort) connectKeepalive();
    if (!pingTimer) pingTimer = setInterval(ping, KEEPALIVE_PING_MS);
    if (!reconnectTimer) {
      reconnectTimer = setInterval(() => {
        if (!isKeepaliveNeeded()) {
          disconnectKeepalive();
          return;
        }
        if (keepalivePort) {
          try { keepalivePort.disconnect(); } catch (error) { /* already gone */ }
          keepalivePort = null;
        }
        connectKeepalive();
      }, PORT_RECONNECT_MS);
    }
  } else {
    disconnectKeepalive();
  }
}

function renderState(state) {
  lastState = state;
  syncKeepalive();

  if (!state || !state.active) {
    removeRecordingIndicator();
    // The page hook is deliberately NOT disarmed here.
    // Arming is owned by the `hookConfig` message, which background.js computes from BOTH recorders
    // in pageHookConfig(). That is the only thing entitled to decide, so it is the only thing that
    // decides.
    return;
  }

  if (!IS_TOP_FRAME) return;

  createRecordingIndicator();
  if (recordingLabelEl) {
    recordingLabelEl.textContent = state.pairAgain ? 'NOT SAVING, PAIR THE EXTENSION AGAIN' : 'RECORDING';
  }
  if (recordingBadgeEl && state.stats) {
    const count = state.stats.endpointCount || 0;
    const label = count === 1 ? 'endpoint' : 'endpoints';
    const queued = state.stats.queuedCount ? ` (${state.stats.queuedCount} queued)` : '';
    recordingBadgeEl.textContent = `${count} ${label}${queued}`;
  }
}

/* ------------------------------------------------------------------ keepalive port */

function connectKeepalive() {
  if (!isKeepaliveNeeded()) return;
  try {
    keepalivePort = chrome.runtime.connect({ name: 'ars0n-keepalive' });
  } catch (error) {
    teardown();
    return;
  }

  keepalivePort.onMessage.addListener((message) => {
    if (!message) return;
    if (message.action === 'state') renderState(message.state);
    if (message.action === 'hookConfig') {
      sendConfigToPage(message.config);
      syncKeepalive();
    }
  });

  keepalivePort.onDisconnect.addListener(() => {
    keepalivePort = null;
    if (isKeepaliveNeeded()) {
      clearTimeout(keepaliveReconnectTimeout);
      keepaliveReconnectTimeout = setTimeout(connectKeepalive, 1000);
    }
  });

  ping();
  try {
    keepalivePort.postMessage({ action: 'needConfig' });
  } catch (error) {
    /* will retry on the next ping */
  }
}

function ping() {
  if (!keepalivePort) return;
  try {
    keepalivePort.postMessage({ action: 'ping' });
  } catch (error) {
    keepalivePort = null;
  }
}

function teardown() {
  disconnectKeepalive();
  removeRecordingIndicator();
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message) return false;
  if (message.action === 'sessionState') {
    renderState(message.state);
    sendResponse({ success: true });
  }
  if (message.action === 'hookConfig') {
    sendConfigToPage(message.config);
    syncKeepalive();
    sendResponse({ success: true });
  }
  if (message.action === 'createPairCode' && IS_TOP_FRAME) {
    createPairCode(message.apiBase).then(sendResponse);
    return true;
  }
  return false;
});

/* ------------------------------------------------------------------ framework page */

const FRAMEWORK_MESSAGE = '__ars0n_framework__';

// The worker asks the framework page for a pairing code when the user starts to record. The request comes
// from this page, so it uses the user's sign-in and the framework takes it. Only the worker gets the code.
async function createPairCode(apiBase) {
  try {
    if (new URL(apiBase).origin !== window.location.origin) return { error: '' };
    const status = await (await fetch(`${apiBase}/auth/status`)).json();
    if (!status.csrf_token) return { error: 'Sign in to Ars0n Framework first, then try again.' };
    const res = await fetch(`${apiBase}/auth/extension/pair-code`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': status.csrf_token },
      body: JSON.stringify({ name: 'Chrome Extension' }),
    });
    const body = await res.json();
    return { pairCode: body.pair_code || '', error: body.message || '' };
  } catch (error) {
    return { error: `The framework did not answer: ${error.message}` };
  }
}

// The framework page says it has opened a recording, so the worker joins it now instead of at its next
// poll. Every page can post this message; the worker answers only the framework it is paired with.
function listenForFrameworkPage() {
  window.addEventListener('message', (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.__ars0n !== FRAMEWORK_MESSAGE) return;
    if (data.action === 'openTarget') {
      const { url, scopeTargetId, until } = data;
      chrome.runtime
        .sendMessage({ action: 'openTarget', url: String(url || ''), scopeTargetId: String(scopeTargetId || ''), until })
        .then((response) => {
          if (!response || !response.success) return;
          window.postMessage({ __ars0n: FRAMEWORK_MESSAGE, action: 'openTargetResult', opened: response.opened }, window.location.origin);
        })
        .catch(() => {});
      return;
    }
    if (data.action !== 'joinAuthRecording') return;
    chrome.runtime
      .sendMessage({ action: 'joinAuthRecording', scopeTargetId: String(data.scopeTargetId || '') })
      .then((response) => {
        if (!response || !response.success) return;
        window.postMessage(
          { __ars0n: FRAMEWORK_MESSAGE, action: 'joinAuthRecordingResult', joined: response.joined, error: response.error || '' },
          window.location.origin
        );
      })
      .catch(() => {});
  });
}

// A link on the framework page to the target, such as the arrow next to its name. While Deep Capture records,
// the worker opens it, because it has to be connected to the tab before the page is requested.
function openRecordedLink(event) {
  const state = lastState;
  if (!state || !state.active || !state.deepCapture || !state.deepCapture.enabled) return;
  if (new URL(state.apiBase).origin !== window.location.origin) return;
  if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const link = event.target.closest && event.target.closest('a[target="_blank"]');
  if (!link || !/^https?:$/.test(link.protocol) || link.origin === window.location.origin) return;
  event.preventDefault();
  const url = link.href;
  chrome.runtime
    .sendMessage({ action: 'openTarget', url, scopeTargetId: state.scopeTargetId, until: Date.now() + 3000 })
    .catch(() => null)
    .then((response) => {
      if (!response || !response.opened) window.open(url, '_blank', 'noopener,noreferrer');
    });
}

function initialize() {
  // Bind the private MessageChannel immediately at document_start before page scripts execute.
  establishPageBridge(null);
  // Runs at document_start so the hook is configured before the page issues its first request.
  void requestConfig().then(() => syncKeepalive());

  if (!IS_TOP_FRAME) {
    // Subframes only need the hook configured and their captures relayed.
    chrome.runtime
      .sendMessage({ action: 'getSessionState' })
      .then((response) => {
        if (response && response.success) lastState = response.state;
      })
      .catch(() => {});
    return;
  }

  listenForFrameworkPage();
  document.addEventListener('click', openRecordedLink);

  // The overlay cannot be drawn before the document root exists, so redraw once it does.
  document.addEventListener('DOMContentLoaded', () => renderState(lastState));

  // Back/forward cache: disconnect cleanly on freeze and reconnect only if a session is active.
  window.addEventListener('pagehide', (event) => {
    if (!event.persisted) return;
    disconnectKeepalive();
  });
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    void requestConfig().then(() => syncKeepalive());
    chrome.runtime
      .sendMessage({ action: 'getSessionState' })
      .then((response) => { if (response && response.success) renderState(response.state); })
      .catch(() => {});
  });

  chrome.runtime
    .sendMessage({ action: 'getSessionState' })
    .then((response) => {
      if (response && response.success) renderState(response.state);
    })
    .catch(() => {});
}

initialize();
