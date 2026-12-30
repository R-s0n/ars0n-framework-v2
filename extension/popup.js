// Popup UI.
//
// The capture state shown here is always read from the service worker, never from a storage flag.
// The previous version mirrored `isCapturing` into chrome.storage.local and rendered that, so after
// the worker was terminated the popup kept showing "Capturing" with frozen counts while nothing was
// actually being recorded.

const DEFAULT_FRAMEWORK_URL = 'http://localhost';
const POLL_INTERVAL_MS = 2000;
// While recording, new hosts turn up in the framework as they are recorded.
const SCOPE_READ_INTERVAL_MS = 15000;

// The categories the framework stores on an auth flow. The values are the ones the API expects; the
// labels are what the user reads.
const AUTH_CATEGORY_LABELS = {
  register: 'Register',
  login: 'Login',
  mfa_otp: 'MFA/OTP',
  magic_link: 'Magic Link',
  reset: 'Reset',
};

// Mirror of lib/scope.js looksLikeAuthHost. popup.html loads popup.js as a classic script and cannot
// import the ES module, so the seed identity-provider patterns are duplicated here exactly. Used
// ONLY to show a quiet "IdP?" hint on a host so the operator notices it might be for signing in; it
// never classifies or sends anything. An auth service not on this list still works - it just gets no hint.
const AUTH_HOST_HINT_PATTERNS = [
  'cognito-idp.*.amazonaws.com', 'cognito-identity.*.amazonaws.com', '*.amazoncognito.com',
  'accounts.google.com', 'oauth2.googleapis.com', 'identitytoolkit.googleapis.com',
  'securetoken.googleapis.com',
  'login.microsoftonline.com', 'login.microsoft.com', 'login.live.com', '*.b2clogin.com',
  '*.okta.com', '*.oktapreview.com', '*.okta-emea.com',
  '*.auth0.com',
  '*.pingone.com', '*.pingidentity.com', '*.onelogin.com',
  'appleid.apple.com',
  'www.facebook.com', 'graph.facebook.com', 'github.com', 'gitlab.com',
  'login.salesforce.com', 'test.salesforce.com', '*.my.salesforce.com',
  '*.clerk.accounts.dev', '*.supabase.co', '*.supabase.in', 'api.stytch.com', '*.stytch.com',
  'api.workos.com', '*.frontegg.com', '*.fusionauth.io', '*.descope.com',
  '*.duosecurity.com',
];
function looksLikeAuthHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.+$/, '').split(':')[0];
  if (!host) return false;
  const esc = (s) => String(s).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  return AUTH_HOST_HINT_PATTERNS.some((pattern) => {
    if (pattern.startsWith('*.')) {
      const base = pattern.slice(2);
      return host === base || host.endsWith('.' + base);
    }
    if (pattern.includes('*')) {
      return new RegExp('^' + pattern.split('*').map(esc).join('[^.]+') + '$').test(host);
    }
    return host === pattern || host.endsWith('.' + pattern);
  });
}

let sessionState = {
  active: false,
  observedOutOfScope: {},
  deepCapture: { enabled: false, attachedTabs: [], errors: [] },
  stats: { requestCount: 0, endpointCount: 0, queuedCount: 0, failedCount: 0, withResponseBody: 0 },
};
// Auth flow recording is its own session in the worker, so the popup keeps its own copy of it and
// never infers one from the other.
let authState = {
  active: false,
  recordingId: null,
  scopeTargetId: null,
  name: '',
  category: 'login',
  stats: { requestCount: 0, queuedCount: 0, failedCount: 0 },
  lastError: null,
};
let frameworkUrl = DEFAULT_FRAMEWORK_URL;
let extensionAuthToken = '';
let extensionAuthUser = null;
let allowInsecureHttp = false;
// Set by Disconnect: from then on only a click on Start pairs again.
let pairingOff = false;
let availableTargets = [];
let isConnected = false;
let targetsLoaded = false;
// The 2s poll is async and setInterval does not wait for the previous tick, so a slow tick could
// stack on the next one. This guard makes it skip rather than overlap.
let pollInFlight = false;
// What the framework says the target covers. The worker reads it, see describeTargetScope in lib/scope.js.
let targetScope = { targetId: '', view: null, error: '', readAt: 0 };
// The tab the popup was opened on: its host, and the hosts it went through since it was on a target.
let currentTab = { host: '', port: '', trail: [], signsIn: false, framework: false, frameworkTarget: '' };
let targetPickerOpen = false;
// Errors raised by a user action stay visible until the next action, so the 2s state poll cannot
// wipe a message the user has not read yet.
let localError = null;
// The recorder's own error and result lines, kept apart from the crawl's so a stopped recording
// cannot overwrite a capture error the user has not read, or the other way round.
let authError = null;
let authResult = null;
let authSectionOpen = false;
let authSectionAutoOpened = false;

document.addEventListener('DOMContentLoaded', async () => {
  const versionEl = document.getElementById('extensionVersion');
  if (versionEl && typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.getManifest === 'function') {
    const manifest = chrome.runtime.getManifest();
    if (manifest && manifest.version) {
      versionEl.textContent = `v${manifest.version}`;
    }
  }
  await loadSettings();
  initializeEventListeners();
  // Register the retry poll BEFORE the first connection check so that even if that check is slow
  // (its fetches are time-bounded but not instant), the poll is already installed and can recover.
  setInterval(pollTick, POLL_INTERVAL_MS);
  await refreshSessionState();
  await refreshAuthState();
  if (!extensionAuthToken && !pairingOff) await pairFromPage();
  await checkFrameworkConnection();
  await loadScope();
});

// One poll tick. Non-reentrant, and it retries the TARGET load whenever we are connected but have
// no targets loaded — not only when disconnected. The old guard was `if (!isConnected)`, which
// never re-ran the target fetch once /api/health had succeeded, so a single stalled or failed
// /api/scopetarget/read left the dropdown stuck on "Loading targets…" until the popup was reloaded.
async function pollTick() {
  if (pollInFlight) return;
  pollInFlight = true;
  try {
    await refreshCurrentTab();
    await refreshSessionState();
    await refreshAuthState();
    if (!isConnected) await checkFrameworkConnection();
    else if (!targetsLoaded) await loadURLTargets();
    if (scopeIsDue()) await (currentScopeTargetId() === targetScope.targetId ? loadTargetScope() : loadScope());
  } finally {
    pollInFlight = false;
  }
}

function initializeEventListeners() {
  document.getElementById('startCaptureBtn').addEventListener('click', startCapture);
  document.getElementById('stopCaptureBtn').addEventListener('click', stopCapture);
  document.getElementById('openFrameworkBtn').addEventListener('click', openFramework);
  document.getElementById('helpLink').addEventListener('click', openHelp);
  document.getElementById('toggleSettingsBtn').addEventListener('click', toggleSettings);
  document.getElementById('saveSettingsBtn').addEventListener('click', saveFrameworkUrl);
  const pairBtn = document.getElementById('pairExtensionBtn');
  if (pairBtn) pairBtn.addEventListener('click', pairWithFramework);
  const unpairBtn = document.getElementById('unpairExtensionBtn');
  if (unpairBtn) unpairBtn.addEventListener('click', unpairFromFramework);
  document.getElementById('captureStatic').addEventListener('change', saveSettings);
  document.getElementById('captureResponseBodies').addEventListener('change', saveSettings);
  document.getElementById('captureMediaBodies').addEventListener('change', saveSettings);
  document.getElementById('deepCapture').addEventListener('change', toggleDeepCapture);
  // Scope belongs to a target, so changing the target changes which extra hosts apply. Without
  // this the list keeps showing the previous target's hosts, which is the thing that made the old
  // global list look correct while it was quietly widening scope.
  document.getElementById('targetSelect').addEventListener('change', () => {
    const nextId = currentScopeTargetId();
    if (nextId) {
      void chrome.storage.local.set({ selectedScopeTargetId: nextId });
    }
    targetPickerOpen = false;
    updateUI();
    void loadScope();
  });
  document.getElementById('switchTargetBtn').addEventListener('click', () => {
    targetPickerOpen = !targetPickerOpen;
    renderTarget();
  });
  ['hostChoiceSignIn', 'hostChoiceAllow'].forEach((id) => {
    const choice = document.getElementById(id);
    choice.addEventListener('change', () => void decideHost(currentTab.host, choice.value));
  });
  wireScopeRules();
  document.getElementById('addHostBtn').addEventListener('click', () => void decideTypedHost('allow'));
  document.getElementById('addAuthHostBtn').addEventListener('click', () => void decideTypedHost('signIn'));
  document.getElementById('addHostInput').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') void decideTypedHost('allow');
  });

  document.getElementById('authFlowToggle').addEventListener('click', () => {
    setAuthSectionOpen(!authSectionOpen);
  });
  document.getElementById('startAuthRecordingBtn').addEventListener('click', startAuthRecording);
  document.getElementById('stopAuthRecordingBtn').addEventListener('click', stopAuthRecording);
  // Remembered across popup closes: the popup is torn down every time it loses focus, and retyping
  // the flow name before every recording gets old fast.
  document.getElementById('authFlowName').addEventListener('change', saveAuthFlowFields);
  document.getElementById('authFlowCategory').addEventListener('change', saveAuthFlowFields);
}

async function loadSettings() {
  const result = await chrome.storage.local.get([
    'captureStatic',
    'captureResponseBodies',
    'captureMediaBodies',
    'deepCapture',
    'frameworkUrl',
    'allowInsecureHttp',
    'extensionAuthToken',
    'extensionAuthUser',
    'pairingOff',
    'authFlowName',
    'authFlowCategory',
  ]);

  // Static assets are captured by default: JavaScript files are among the highest-value artifacts
  // in the URL workflow (LinkFinder reads them), and excluding them by default meant the most
  // useful responses were being thrown away.
  document.getElementById('captureStatic').checked = result.captureStatic !== false;
  document.getElementById('captureResponseBodies').checked = result.captureResponseBodies !== false;
  document.getElementById('captureMediaBodies').checked = result.captureMediaBodies !== false;
  document.getElementById('deepCapture').checked = Boolean(result.deepCapture);

  frameworkUrl = result.frameworkUrl || DEFAULT_FRAMEWORK_URL;
  allowInsecureHttp = Boolean(result.allowInsecureHttp);
  extensionAuthToken = String(result.extensionAuthToken || '').trim();
  extensionAuthUser = result.extensionAuthUser || null;
  pairingOff = Boolean(result.pairingOff);
  document.getElementById('frameworkUrl').value = frameworkUrl;
  const insecureEl = document.getElementById('allowInsecureHttp');
  if (insecureEl) insecureEl.checked = allowInsecureHttp;
  renderPairingStatus();

  document.getElementById('authFlowName').value = result.authFlowName || '';
  document.getElementById('authFlowCategory').value = result.authFlowCategory || 'login';
}

function renderPairingStatus() {
  const badgeEl = document.getElementById('pairingStatusBadge');
  const pairBlock = document.getElementById('pairInputBlock');
  const unpairBtn = document.getElementById('unpairExtensionBtn');
  if (!badgeEl) return;
  if (extensionAuthToken) {
    const label =
      (extensionAuthUser && (extensionAuthUser.displayName || extensionAuthUser.email)) ||
      'Paired Account';
    badgeEl.textContent = `Paired as ${label}`;
    badgeEl.className = 'small mb-2 text-light';
    if (pairBlock) pairBlock.classList.add('d-none');
    if (unpairBtn) unpairBtn.classList.remove('d-none');
  } else {
    badgeEl.textContent = 'Not connected. Press Start with Ars0n Framework open and signed in, or paste a pairing code from Account security.';
    badgeEl.className = 'small mb-2 text-warning';
    if (pairBlock) pairBlock.classList.remove('d-none');
    if (unpairBtn) unpairBtn.classList.add('d-none');
  }
}

function withExtensionAuthHeaders(options) {
  const opts = { ...(options || {}) };
  if (extensionAuthToken) {
    opts.headers = {
      ...(opts.headers || {}),
      Authorization: `Bearer ${extensionAuthToken}`,
    };
  }
  return opts;
}

function isPopupLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
}

function normalizePopupFrameworkUrl(raw, allowInsecure) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { ok: false, error: 'Please enter a framework URL' };
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    const host = candidate.split('/')[0].split(':')[0].toLowerCase();
    candidate = (isPopupLoopbackHost(host) ? 'http://' : 'https://') + candidate;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: 'Invalid framework URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Framework URL must use http:// or https://' };
  }
  if (parsed.protocol === 'http:' && !isPopupLoopbackHost(parsed.hostname) && !allowInsecure) {
    return {
      ok: false,
      error: 'Remote framework URLs require https:// (check Allow insecure HTTP only on a trusted LAN).',
    };
  }
  return { ok: true, url: parsed.origin + parsed.pathname.replace(/\/+$/, '') };
}

async function saveAuthFlowFields() {
  await chrome.storage.local.set({
    authFlowName: document.getElementById('authFlowName').value.trim(),
    authFlowCategory: document.getElementById('authFlowCategory').value || 'login',
  });
}

function currentSettings() {
  return {
    captureStatic: document.getElementById('captureStatic').checked,
    captureResponseBodies: document.getElementById('captureResponseBodies').checked,
    captureMediaBodies: document.getElementById('captureMediaBodies').checked,
    deepCapture: document.getElementById('deepCapture').checked,
  };
}

async function saveSettings() {
  const settings = currentSettings();
  await chrome.storage.local.set({
    captureStatic: settings.captureStatic,
    captureResponseBodies: settings.captureResponseBodies,
    captureMediaBodies: settings.captureMediaBodies,
  });

  if (sessionState.active) {
    await sendToWorker({ action: 'updateSettings', settings });
    await refreshSessionState();
  }
}

// Deep capture can be turned on and off mid-session: attaching or detaching the debugger does not
// disturb the recording, so there is no reason to make the user restart to change their mind.
async function toggleDeepCapture() {
  const checkbox = document.getElementById('deepCapture');
  const enabled = checkbox.checked;
  const response = await sendToWorker({ action: 'setDeepCapture', enabled });
  if (response && !response.success) {
    localError = response.error || 'Could not change deep capture';
  }
  await refreshSessionState();
}

/* ------------------------------------------------------------------ the scope of the target */

// Two answers can pass each other, and the older one must not win.
let scopeReads = 0;

async function loadTargetScope() {
  const targetId = currentScopeTargetId();
  const read = ++scopeReads;
  const before = targetScope.targetId === targetId ? targetScope.view : null;
  if (targetScope.targetId !== targetId) {
    targetScope = { targetId, view: null, error: '', readAt: 0 };
    scopeNote = '';
    renderScope();
  }
  if (!targetId) return;

  const response = await sendToWorker({ action: 'getTargetScope', scopeTargetId: targetId });
  if (read !== scopeReads) return;
  const view = (response && response.success && response.scope) || null;
  const error = view ? '' : (response && response.error) || 'The scope could not be read.';
  targetScope = { targetId, view, error, readAt: Date.now() };
  renderScope();
  if (before && view && before.version !== view.version) await loadScopeRules();
}

function loadScope() {
  return Promise.all([loadScopeRules(), loadTargetScope()]);
}

function scopeIsDue() {
  const targetId = currentScopeTargetId();
  if (targetId !== targetScope.targetId) return true;
  if (!isConnected || !targetId) return false;
  const waited = Date.now() - targetScope.readAt > SCOPE_READ_INTERVAL_MS;
  if (!sessionState.active) return waited && Boolean(targetScope.error);
  return waited || Boolean(targetScope.view && targetScope.view.version !== sessionState.scopeVersion);
}

// What a decision did not change, or why it was refused.
let scopeNote = '';
// host -> the decision on its way, so the poll cannot enable a button the user just pressed.
const pendingDecisions = new Map();
// One at a time, so a slow answer cannot bring back a row that a later one removed.
let decisions = Promise.resolve();

// decision is 'allow', 'signIn' or 'undo', see HOST_DECISIONS in lib/scope.js. The framework stores it.
async function decideHost(host, decision) {
  const targetId = currentScopeTargetId();
  if (!targetId || pendingDecisions.has(host)) return false;
  pendingDecisions.set(host, decision);
  scopeNote = '';
  renderScope();

  decisions = decisions.then(() => sendToWorker({ action: 'decideHost', scopeTargetId: targetId, host, decision }));
  const response = await decisions;
  pendingDecisions.delete(host);
  if (targetId === currentScopeTargetId()) {
    if (response && response.success) {
      scopeReads += 1;
      targetScope = { targetId, view: response.scope, error: '', readAt: Date.now() };
      scopeNote = response.note || '';
    } else {
      scopeNote = (response && response.error) || 'This was not saved. Try again.';
    }
  }
  await refreshSessionState();
  return Boolean(response && response.success);
}

async function decideTypedHost(decision) {
  const input = document.getElementById('addHostInput');
  const host = input.value.trim();
  if (host && await decideHost(host, decision)) input.value = '';
}

function sendToWorker(message) {
  return chrome.runtime.sendMessage(message).catch((error) => ({ success: false, error: error.message }));
}

// fetch() has no timeout, so a socket the framework accepts but never answers (its backend busy
// ingesting the recording's capture batches on the same localhost origin, a half-open socket after
// the machine slept) leaves the await pending forever — neither the success path nor the catch
// runs. That is the mechanism behind the popup wedging on "Loading targets…" with no recovery until
// reload. Bounding every framework fetch turns a stall into a reject the caller's catch handles and
// the poll retries. The default is deliberately generous so a legitimately slow-but-working
// localhost is not aborted mid-response.
function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 8000);
  const authed = withExtensionAuthHeaders(options);
  return fetch(url, { ...authed, signal: controller.signal }).finally(() => clearTimeout(timer));
}

async function fetchJSONWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 8000);
  try {
    const authed = withExtensionAuthHeaders(options);
    const res = await fetch(url, { ...authed, signal: controller.signal });
    let body = null;
    try {
      body = await res.json();
    } catch (error) {
      if (error && error.name === 'AbortError') throw error;
      /* non-JSON body */
    }
    return { ok: res.ok, status: res.status, body };
  } finally {
    clearTimeout(timer);
  }
}

/* ------------------------------------------------------------------ scope rendering */

function chip(text, variant, onRemove) {
  const span = document.createElement('span');
  span.className = `badge bg-${variant} d-inline-flex align-items-center gap-1`;
  span.style.fontSize = '10px';
  span.style.fontWeight = '500';
  span.appendChild(document.createTextNode(text));

  if (onRemove) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn-close btn-close-white';
    button.style.fontSize = '6px';
    button.setAttribute('aria-label', `Remove ${text}`);
    button.addEventListener('click', onRemove);
    span.appendChild(button);
  }
  return span;
}

function renderChips(listId, hosts, variantOf) {
  const list = document.getElementById(listId);
  list.textContent = '';
  hosts.forEach(({ host, undo }) => {
    list.appendChild(chip(host, variantOf(undo), undo ? () => void decideHost(host, 'undo') : null));
  });
}

/* ------------------------------------------------------------------ the target and the tab */

const plainHost = (host) => String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/^www\./, '');
const isAddress = (host) => /^\d+(\.\d+){3}$/.test(host) || host.includes(':');

// Every host that is the server of a target: the one it was made with and the others that lead to it.
function hostsOfTarget(target) {
  const own = normalizeTargetUrl(target.scope_target || target.target || target.url);
  return [own && own.hostname, ...(target.other_hosts || [])].filter(Boolean).map(plainHost);
}

// The target that a tab is about. On the framework it is the target of the open page. A server can be
// opened by its name or by its address, and a login can
// start on another host, so all of these count. Of several, the one that is open in the framework wins.
function chooseTarget(targets, tab, lastId) {
  const best = (list) => list.find((t) => t.active) || list.find((t) => t.id === lastId) || list[0];
  const of = (host) => targets.filter((t) => hostsOfTarget(t).includes(plainHost(host)));

  const shown = tab.frameworkTarget && targets.find((t) => t.id === tab.frameworkTarget);
  if (shown) return shown;

  const here = tab.host ? of(tab.host) : [];
  if (here.length) {
    const samePort = here.filter((t) => normalizeTargetUrl(t.scope_target).port === tab.port);
    return best(samePort.length ? samePort : here);
  }
  const from = [...tab.trail].reverse().map(of).find((list) => list.length);
  if (from) return best(from);
  const signsInHere = targets.filter((t) => t.sign_in_host && plainHost(t.sign_in_host) === plainHost(tab.host));
  return best(signsInHere) || targets.find((t) => t.active) || targets.find((t) => t.id === lastId) || null;
}

// What the popup says about the tab: one line, the way it took, and the host to ask about.
function describeTab(target, tab, view) {
  if (!target) return { line: '', trail: [], ask: '', choice: '', decided: false };
  if (tab.framework) {
    const line = sessionState.active ? 'Now press Open target on the framework page.' : 'Press Start, then Open target on the framework page.';
    return { line, trail: [], ask: '', choice: '', decided: false };
  }
  const own = hostsOfTarget(target);
  const isOwn = (host) => own.includes(plainHost(host));
  const holds = (list, host) => (list || []).some((h) => h.host === host);
  const hasBoth = own.some(isAddress) && own.some((host) => !isAddress(host));
  const by = (host) => (isAddress(host) ? 'IP address' : 'name');
  const start = tab.trail.findIndex(isOwn);
  const signsIn = (host) => host === target.sign_in_host || Boolean(view && holds(view.signIn, host)) ||
    (start >= 0 && host === tab.host && tab.signsIn);

  let way = start < 0 ? [] : tab.trail.slice(start);
  if (tab.host && way.at(-1) !== tab.host) way = [...way, tab.host];
  if (!way.some(isOwn) && signsIn(tab.host)) way = [normalizeTargetUrl(target.scope_target).hostname, tab.host];
  const cameFromTarget = way.slice(0, -1).some(isOwn);

  let line = 'This tab is not your target.';
  if (!tab.host) line = 'Open your target in this tab.';
  else if (isOwn(tab.host)) {
    const beenAway = way.slice(0, -1).some((host) => !isOwn(host));
    if (beenAway) line = `Back on your target${hasBoth ? `, opened by its ${by(tab.host)}` : ''}.`;
    else line = `This tab is your target${hasBoth ? `, opened by its ${by(tab.host)}` : ''}.`;
  } else if (view && holds(view.inScope, tab.host)) line = 'Another host that you test too.';
  else if (signsIn(tab.host)) line = 'Another host, but your target sent you here to sign in.';
  else if (cameFromTarget) line = 'Another host. You came here from your target.';

  const ask = tab.host && !isOwn(tab.host) && cameFromTarget ? tab.host : '';
  let choice = '';
  if (ask && view && holds(view.inScope, ask)) choice = 'allow';
  else if (ask && signsIn(ask)) choice = 'signIn';

  const note = (host) => {
    if (isOwn(host)) return hasBoth ? `Your target, by ${isAddress(host) ? 'IP' : 'name'}` : 'Your target';
    if (view && holds(view.inScope, host)) return 'Tested too';
    return signsIn(host) ? 'Sign-in only' : 'Another host';
  };
  return {
    line,
    trail: way.length > 1 && cameFromTarget
      ? way.map((host, i) => ({ host, note: note(host), here: i === way.length - 1 }))
      : [],
    ask,
    choice,
    // Not stored yet. Starting to record stores it.
    decided: Boolean(ask && view && (holds(view.signIn, ask) || holds(view.inScope, ask))),
  };
}

async function refreshCurrentTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const url = tab && /^https?:/i.test(tab.url || '') ? new URL(tab.url) : null;
    const framework = Boolean(url) && url.origin === new URL(frameworkUrl).origin;
    const answer = url ? await sendToWorker({ action: 'getTabTrail', tabId: tab.id, url: url.origin + url.pathname }) : null;
    currentTab = {
      host: url ? url.hostname.replace(/^\[|\]$/g, '') : '',
      port: url ? url.port : '',
      trail: (answer && answer.success && answer.trail) || [],
      signsIn: Boolean(answer && answer.signsIn),
      framework,
      frameworkTarget: framework ? (/[?&]t=([^&]+)/.exec(url.hash) || [])[1] || '' : '',
    };
  } catch (error) {
    currentTab = { host: '', port: '', trail: [], signsIn: false, framework: false, frameworkTarget: '' };
  }
}

let lastTargetSignature = null;

function renderTarget() {
  const target = availableTargets.find((t) => t.id === currentScopeTargetId()) || null;
  const locked = sessionState.active || authState.active;
  const view = targetScope.view;
  const about = describeTab(target, currentTab, view);
  const deciding = pendingDecisions.has(about.ask);
  const signature = JSON.stringify([target, locked, about, targetPickerOpen, deciding, scopeRulesActive, view && [view.signIn, view.inScope]]);
  if (signature === lastTargetSignature) return;
  lastTargetSignature = signature;

  const show = (id, on) => document.getElementById(id).classList.toggle('d-none', !on);
  const own = target ? normalizeTargetUrl(target.scope_target) : null;
  const names = target ? [own ? own.host : target.scope_target, ...(target.other_hosts || [])] : [];
  names.sort((a, b) => isAddress(plainHost(a.replace(/:\d+$/, ''))) - isAddress(plainHost(b.replace(/:\d+$/, ''))));
  document.getElementById('targetName').textContent = names[0] || '';
  document.getElementById('targetAddress').textContent = names.slice(1).join(', ');
  show('targetName', target);
  show('targetAddress', names.length > 1);
  show('switchTargetBtn', target && !locked);
  show('targetPicker', !target || (targetPickerOpen && !locked));
  document.getElementById('switchTargetBtn').setAttribute('aria-expanded', String(targetPickerOpen));

  document.getElementById('tabLine').textContent = about.line;
  show('tabLine', about.line);

  const trail = document.getElementById('tabTrail');
  trail.textContent = '';
  about.trail.forEach(({ host, note, here }) => {
    const step = document.createElement('li');
    if (here) step.className = 'is-here';
    const name = document.createElement('span');
    name.className = 'mono';
    name.textContent = host;
    const what = document.createElement('small');
    what.textContent = here ? `${note}. You are here.` : note;
    step.appendChild(name);
    step.appendChild(what);
    trail.appendChild(step);
  });
  show('tabTrail', about.trail.length);

  // With allow rules in place a decision about one host would change nothing.
  show('hostChoice', about.ask && view && !scopeRulesActive);
  document.getElementById('hostChoiceQuestion').textContent = `What about ${about.ask}?`;
  const signIn = document.getElementById('hostChoiceSignIn');
  const allow = document.getElementById('hostChoiceAllow');
  signIn.checked = about.choice === 'signIn';
  allow.checked = about.choice === 'allow';
  signIn.disabled = deciding;
  allow.disabled = deciding;
}

let lastScopeSignature = null;

function renderScope() {
  renderTarget();
  const { targetId, view, error } = targetScope;
  const recording = sessionState.active;
  const problem = (recording && sessionState.scopeError) || error || (view && view.problem) || '';

  let line = 'Select a target to see its scope.';
  if (view) line = view.line;
  else if (error && recording) line = 'The scope of this target could not be read.';
  else if (error) line = 'The scope of this target is not known, so a recording cannot start.';
  else if (targetId || currentScopeTargetId()) line = 'Reading the scope...';

  // Only rebuilt when something changed, or the poll would replace a button under the pointer.
  const signature = JSON.stringify([line, view, problem, scopeNote]);
  if (signature !== lastScopeSignature) {
    lastScopeSignature = signature;
    const show = (id, text) => {
      const el = document.getElementById(id);
      el.textContent = text;
      el.classList.toggle('d-none', !text);
    };
    show('scopeLine', line);
    show('scopeRecorded', view ? view.recorded : '');
    show('scopeProblem', problem);
    show('scopeNote', scopeNote);

    const signIn = view ? view.signIn : [];
    renderChips('scopeHostList', view ? view.inScope : [], (undo) => (undo ? 'danger' : 'secondary'));
    renderChips('authHostList', signIn, () => 'info');
    document.getElementById('authHostsBlock').classList.toggle('d-none', !signIn.length);
    ['addHostInput', 'addHostBtn', 'addAuthHostBtn'].forEach((id) => {
      document.getElementById(id).disabled = !view;
    });
  }

  renderHostList(hostLists.waiting, view ? view.waiting : []);
  // Object key order is first-seen order, preserved by the service worker.
  const observed = recording ? sessionState.observedOutOfScope || {} : {};
  renderHostList(hostLists.observed, Object.keys(observed).map((host) => ({ host, count: observed[host] })));
}

// The hosts the popup asks about. `waiting` are recorded hosts of the target's own domain, `observed` are
// hosts of other domains that are not recorded.
//
// Both lists are click targets that change while traffic is flowing, so they are reconciled rather than
// rebuilt: a row never moves, is never replaced, and none is left out for length.
const hostLists = {
  waiting: { blockId: 'waitingBlock', listId: 'waitingList', rows: new Map() },
  observed: { blockId: 'outOfScopeBlock', listId: 'outOfScopeList', rows: new Map() },
};

function decisionButton(host, decision, label, variant, width, title) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = `btn btn-outline-${variant} btn-sm py-0 px-1 flex-shrink-0`;
  button.style.fontSize = '10px';
  button.style.width = width;
  button.textContent = label;
  button.title = title;
  button.addEventListener('click', () => void decideHost(host, decision));
  return { button, decision, label };
}

function createHostRow(host) {
  const row = document.createElement('div');
  row.className = 'd-flex align-items-center gap-2 px-2 py-1 rounded';

  const label = document.createElement('span');
  label.className = 'text-truncate flex-grow-1';
  label.style.fontSize = '11px';
  label.title = host;
  label.textContent = host;

  // A quiet "IdP?" hint on a host that matches a known identity-provider pattern. Suggestion only:
  // it never decides or sends anything.
  const hint = document.createElement('span');
  hint.className = 'text-info flex-shrink-0';
  hint.style.fontSize = '9px';
  if (looksLikeAuthHost(host)) {
    hint.textContent = 'IdP?';
    hint.title = 'Looks like an identity provider. "Sign-in only" records it so the session can be '
      + 'refreshed, and it is never scanned.';
  }

  // The count lives in its own fixed-width cell. Inline in the label, it pushed the buttons
  // sideways every time it grew a digit.
  const count = document.createElement('span');
  count.className = 'text-muted text-end flex-shrink-0';
  count.style.fontSize = '10px';
  count.style.width = '38px';
  count.title = 'Requests seen';

  const buttons = [
    decisionButton(host, 'signIn', 'Sign-in only', 'info', '68px',
      'Recorded so the session can be refreshed, never scanned'),
    decisionButton(host, 'allow', 'Allow', 'danger', '46px', 'Tools may send requests to this host'),
  ];
  [label, hint, count, ...buttons.map((b) => b.button)].forEach((cell) => row.appendChild(cell));
  return { row, count, buttons };
}

function renderHostList({ blockId, listId, rows }, hosts) {
  const counts = new Map(hosts.map(({ host, count }) => [host, String(count)]));
  document.getElementById(blockId).classList.toggle('d-none', !counts.size);

  rows.forEach((entry, host) => {
    if (counts.has(host)) return;
    entry.row.remove();
    rows.delete(host);
  });
  counts.forEach((count, host) => {
    if (rows.has(host)) return;
    const entry = createHostRow(host);
    rows.set(host, entry);
    document.getElementById(listId).appendChild(entry.row);
  });

  let index = 0;
  rows.forEach((entry, host) => {
    if (entry.count.textContent !== counts.get(host)) entry.count.textContent = counts.get(host);

    // A row that survives its own decision means it was refused; the buttons have to come back.
    const pending = pendingDecisions.get(host);
    entry.buttons.forEach(({ button, decision, label }) => {
      const text = pending === decision ? '…' : label;
      if (button.disabled !== Boolean(pending)) button.disabled = Boolean(pending);
      if (button.textContent !== text) button.textContent = text;
    });

    // Alternating tint so a host reads across to its own buttons on a long list.
    const shade = index % 2 === 1 ? 'rgba(220, 53, 69, 0.14)' : 'transparent';
    if (entry.row.style.backgroundColor !== shade) entry.row.style.backgroundColor = shade;
    index += 1;
  });
}

/* ------------------------------------------------------------------ scope rules */

// The popup never parses a rule itself.
//
// popup.js is loaded as a plain script, not a module, so it could not import the parser without
// breaking popup.test.mjs, which runs this file through vm. But the better reason is that every
// sentence shown here comes from /scope-rules/preview, which is the SAME evaluator that will
// enforce the rule. A locally computed sentence could differ from the enforced boundary, and a
// preview that disagrees with enforcement is worse than no preview.

let scopeRules = [];
let scopeRulesActive = false;
let scopeRulesRead = true;
let previewTimer = null;
let lastPreviewText = '';

function currentScopeTargetId() {
  const select = document.getElementById('targetSelect');
  return (sessionState.active && sessionState.scopeTargetId)
    ? sessionState.scopeTargetId
    : (select ? select.value : '');
}

async function loadScopeRules() {
  const targetId = currentScopeTargetId();
  const list = document.getElementById('scopeRuleList');
  if (!list) return;

  if (!targetId) {
    scopeRules = [];
    scopeRulesActive = false;
    scopeRulesRead = true;
    renderScopeRules();
    return;
  }
  try {
    const res = await fetchJSONWithTimeout(`${frameworkUrl}/api/scope-rules/${targetId}`, {}, 8000);
    if (!res.ok) throw new Error(`framework returned ${res.status}`);
    const body = res.body || {};
    scopeRules = [...(body.rules || []), ...(body.inherited_rules || [])];
    scopeRulesActive = !!body.allow_rules_present;
    scopeRulesRead = true;
  } catch (error) {
    scopeRules = [];
    scopeRulesActive = false;
    scopeRulesRead = false;
  }
  renderScopeRules();
}

function renderScopeRules() {
  const list = document.getElementById('scopeRuleList');
  if (!list) return;
  list.textContent = '';

  const banner = document.getElementById('scopeRulesActive');
  if (banner) banner.classList.toggle('d-none', !scopeRulesActive);
  renderTarget();

  if (!scopeRules.length) {
    const empty = document.createElement('div');
    empty.className = 'text-muted';
    empty.style.fontSize = '11px';
    empty.textContent = scopeRulesRead
      ? 'No rules. The line above says what is in scope.'
      : 'The scope rules could not be read.';
    list.appendChild(empty);
    return;
  }

  scopeRules.forEach((rule) => {
    const row = document.createElement('div');
    row.className = 'd-flex align-items-start gap-2 mb-1';

    const dot = document.createElement('span');
    const effectBadge = rule.effect === 'deny' ? 'danger' : rule.effect === 'auth' ? 'info' : 'secondary';
    dot.className = `badge bg-${effectBadge} flex-shrink-0`;
    dot.style.fontSize = '9px';
    dot.textContent = rule.effect === 'deny' ? 'DENY' : rule.effect === 'auth' ? 'AUTH' : 'ALLOW';

    const text = document.createElement('div');
    text.className = 'flex-grow-1';
    text.style.fontSize = '11px';
    // The SENTENCE is the primary text, not the pattern. A chip reading "example.com" silently
    // means "and every subdomain", which is exactly what gets misread.
    text.textContent = rule.sentence;
    if (!rule.enabled) {
      text.textContent += '  (off)';
      text.classList.add('text-muted');
    }

    const code = document.createElement('div');
    code.className = 'text-muted';
    code.style.fontSize = '10px';
    code.textContent = rule.from ? `${rule.canonical} (set on ${rule.from})` : rule.canonical;
    text.appendChild(code);

    row.appendChild(dot);
    row.appendChild(text);
    list.appendChild(row);
    if (rule.from) return; // changed on the target it belongs to

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'btn btn-link btn-sm text-danger p-0 flex-shrink-0';
    remove.style.fontSize = '11px';
    remove.textContent = '✕';
    remove.title = 'Remove this rule';
    remove.addEventListener('click', () => void removeScopeRule(rule.id));
    row.appendChild(remove);
  });
}

async function previewScopeRule(typed) {
  const out = document.getElementById('scopeRulePreview');
  if (!out) return;
  if (!typed.trim()) {
    out.textContent = '';
    out.className = 'small mt-1';
    return;
  }
  try {
    const res = await fetchJSONWithTimeout(`${frameworkUrl}/api/scope-rules/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope_target_id: currentScopeTargetId(), typed }),
    }, 8000);
    const body = res.body || {};
    if (!body.ok) {
      out.className = 'small mt-1 text-danger';
      out.textContent = body.error || 'not a valid rule';
      return;
    }
    const bits = [body.rule.sentence];
    const added = (body.newly_allowed || []).length;
    const denied = (body.newly_denied || []).length;
    if (added) bits.push(`+${added} host${added === 1 ? '' : 's'} already seen`);
    if (denied) bits.push(`−${denied} currently in scope`);
    out.className = body.warning ? 'small mt-1 text-warning' : 'small mt-1 text-muted';
    out.textContent = bits.join('  ·  ') + (body.warning ? '  ·  ' + body.warning : '');
  } catch (error) {
    out.className = 'small mt-1 text-muted';
    out.textContent = '';
  }
}

// Live preview for the input. A single rule gets the real server preview (the same evaluator that
// will enforce it). A pasted block of several rules cannot be previewed one-shot server-side, so it
// just reports how many are ready; each is validated for real when Add runs.
async function previewScopeInput(typed) {
  const out = document.getElementById('scopeRulePreview');
  if (!out) return;
  const rules = splitScopeRuleBlock(typed);
  if (rules.length === 0) {
    out.textContent = '';
    out.className = 'small mt-1';
    return;
  }
  if (rules.length === 1) {
    await previewScopeRule(rules[0]);
    return;
  }
  out.className = 'small mt-1 text-muted';
  out.textContent = `${rules.length} rules ready. Ctrl+Enter or Add to apply.`;
}

// Splits a pasted block into individual rule strings, so an operator can add many rules at once
// instead of one line at a time.
//
// Newlines are always a boundary: no rule spans two lines. Commas are a boundary too, EXCEPT on a
// line that is a regex rule, because a regex repetition like {1,3} contains a comma and splitting on
// it would break the pattern. A line whose body (after an optional leading "!") begins with
// re:/regex: is therefore kept whole. Blank pieces are dropped and exact duplicates collapse (a
// pasted block that overlaps an earlier one is common), preserving first-seen order. Pure and free
// of the DOM so popup.test.mjs can exercise it directly.
function splitScopeRuleBlock(text) {
  const out = [];
  const seen = new Set();
  const push = (piece) => {
    const rule = String(piece).trim();
    if (!rule) return;
    const key = rule.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push(rule);
  };
  String(text === null || text === undefined ? '' : text)
    .split(/\r\n|\r|\n/)
    .forEach((line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      // A regex rule may legitimately contain commas ({m,n}); never comma-split one.
      if (/^!?\s*(re|regex):/i.test(trimmed)) {
        push(trimmed);
        return;
      }
      trimmed.split(',').forEach(push);
    });
  return out;
}

// POSTs one typed rule and normalises the outcome. 428 means the rule can admit unknown hosts or shuts
// out the target itself, and needs a deliberate second act, whose token is the rule's own canonical text (see CreateScopeRule). The
// add is idempotent server-side (ON CONFLICT DO UPDATE), so re-sending an existing rule is a 201,
// not an error, which is why a re-pasted block does not report failures.
async function postScopeRule(targetId, typed, confirmWide) {
  try {
    const res = await fetchWithTimeout(`${frameworkUrl}/api/scope-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope_target_id: targetId, typed, confirm_wide: confirmWide || '' }),
    }, 8000);
    if (res.status === 428) {
      const message = await res.text();
      const canonical = (message.match(/confirm_wide exactly as "([^"]+)"/) || [])[1] || '';
      return { ok: false, confirm: true, canonical, message: message.split(' It has not been saved.')[0] };
    }
    if (!res.ok) {
      const message = (await res.text()) || `framework returned ${res.status}`;
      return { ok: false, message };
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, message: error.message };
  }
}

// Adds every rule in the input. One line, one rule, or a whole pasted block all take the same path.
// Rules that need a confirmation are collected and confirmed ONCE at the end rather than one prompt each, and on any
// failure the input is rewritten to just the lines that still need attention so nothing an operator
// typed is lost.
async function addScopeRule() {
  const input = document.getElementById('scopeRuleInput');
  const out = document.getElementById('scopeRulePreview');
  const targetId = currentScopeTargetId();
  const rules = splitScopeRuleBlock(input ? input.value : '');
  if (!rules.length) return;
  if (!targetId) {
    if (out) {
      out.className = 'small mt-1 text-danger';
      out.textContent = 'Select a target first.';
    }
    return;
  }

  if (out) {
    out.className = 'small mt-1 text-muted';
    out.textContent = `Adding ${rules.length} rule${rules.length === 1 ? '' : 's'}...`;
  }

  const applied = [];
  const failed = [];   // { typed, message }
  const needConfirm = [];  // { typed, canonical, message }

  for (const typed of rules) {
    const result = await postScopeRule(targetId, typed, '');
    if (result.ok) applied.push(typed);
    else if (result.confirm) needConfirm.push({ typed, canonical: result.canonical, message: result.message });
    else failed.push({ typed, message: result.message });
  }

  // Confirmed together: one dialog listing them, not N interruptions in a row.
  if (needConfirm.length) {
    const ok = window.confirm(
      `${needConfirm.map((w) => `${w.typed}\n${w.message}`).join('\n\n')}\n\n`
      + `Add ${needConfirm.length === 1 ? 'this rule' : 'these rules'} anyway?`);
    for (const w of needConfirm) {
      if (!ok) { failed.push({ typed: w.typed, message: 'skipped; needs confirmation' }); continue; }
      if (!w.canonical) { failed.push({ typed: w.typed, message: 'could not confirm' }); continue; }
      const result = await postScopeRule(targetId, w.typed, w.canonical);
      if (result.ok) applied.push(w.typed);
      else failed.push({ typed: w.typed, message: result.message || 'not added' });
    }
  }

  // Keep only what still needs attention; everything applied cleanly disappears from the box.
  if (input) input.value = failed.map((f) => f.typed).join('\n');
  lastPreviewText = input ? input.value : '';

  await loadScopeRules();
  await loadTargetScope(); // a running recording goes by the new rules from here on

  renderScopeAddSummary(out, applied, failed);
}

// The outcome line under the input. Successes are counted; each failure is named with its own
// reason, so a single bad line in a large paste is findable rather than swallowed by a count.
function renderScopeAddSummary(out, applied, failed) {
  if (!out) return;
  const parts = [];
  if (applied.length) parts.push(`${applied.length} added`);
  if (failed.length) parts.push(`${failed.length} not added`);
  out.className = 'small mt-1 ' + (failed.length ? 'text-danger' : 'text-muted');
  out.textContent = parts.join('  ·  ') || 'Nothing to add.';
  failed.forEach((f) => {
    const line = document.createElement('div');
    line.style.fontSize = '10px';
    line.textContent = `${f.typed}: ${f.message}`;
    out.appendChild(line);
  });
}

async function removeScopeRule(ruleId) {
  const showProblem = (message) => {
    const out = document.getElementById('scopeRulePreview');
    if (!out) return;
    out.className = 'small mt-1 text-danger';
    out.textContent = message;
  };
  try {
    const res = await fetchWithTimeout(`${frameworkUrl}/api/scope-rules/${ruleId}`, { method: 'DELETE' }, 8000);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      showProblem(body.message || `The framework did not remove this rule (HTTP ${res.status}).`);
    }
    await loadScopeRules();
    await loadTargetScope();
  } catch (error) {
    showProblem('Could not reach the framework, so the rule is still there. Try again.');
  }
}

function wireScopeRules() {
  const input = document.getElementById('scopeRuleInput');
  const add = document.getElementById('scopeRuleAdd');
  const help = document.getElementById('scopeRulesHelpToggle');
  if (!input || !add) return;

  add.addEventListener('click', () => void addScopeRule());
  // This is a textarea now, so Enter inserts a newline and a block can be composed or pasted.
  // Ctrl/Cmd+Enter applies, matching the "send" convention of a multi-line field.
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      void addScopeRule();
    }
  });
  // Debounced so a preview request is not sent per keystroke.
  input.addEventListener('input', () => {
    const typed = input.value;
    if (typed === lastPreviewText) return;
    lastPreviewText = typed;
    if (previewTimer) clearTimeout(previewTimer);
    previewTimer = setTimeout(() => void previewScopeInput(typed), 300);
  });
  if (help) {
    help.addEventListener('click', (event) => {
      event.preventDefault();
      document.getElementById('scopeRulesHelp').classList.toggle('d-none');
    });
  }
}

function renderDeepCaptureStatus() {
  const el = document.getElementById('deepCaptureStatus');
  const deep = sessionState.deepCapture;

  if (!sessionState.active || !deep || !deep.enabled) {
    el.classList.add('d-none');
    return;
  }

  el.classList.remove('d-none');
  el.textContent = '';

  const attached = document.createElement('div');
  attached.className = 'text-light';
  attached.style.fontSize = '11px';
  const count = (deep.attachedTabs || []).length;
  attached.textContent = `Attached to ${count} tab${count === 1 ? '' : 's'}`;
  el.appendChild(attached);

  // Attach failures are per tab, not fatal. The usual cause is DevTools already being open there,
  // and the user can only fix it if we say so.
  (deep.errors || []).slice(0, 3).forEach((error) => {
    const line = document.createElement('div');
    line.className = 'text-warning';
    line.style.fontSize = '10px';
    const reason = /already attached|Another debugger/i.test(error.error || '')
      ? 'DevTools is open on this tab'
      : error.error;
    line.textContent = `Tab ${error.tabId}: ${reason}`;
    el.appendChild(line);
  });
}

async function refreshSessionState() {
  const response = await sendToWorker({ action: 'getSessionState' });
  if (response && response.success && response.state) {
    sessionState = response.state;
  }
  updateUI();
}

async function refreshAuthState() {
  const response = await sendToWorker({ action: 'getAuthRecordingState' });
  if (response && response.success && response.state) {
    authState = response.state;
  }
  updateUI();
}

async function checkFrameworkConnection() {
  const indicator = document.getElementById('connectionIndicator');

  try {
    const response = await fetchWithTimeout(`${frameworkUrl}/api/health`, { method: 'GET', mode: 'cors' }, 6000);
    if (!response.ok) throw new Error('Framework not responding');

    isConnected = true;
    indicator.innerHTML = '<i class="bi bi-circle-fill text-danger"></i> <span>Connected</span>';
    await loadURLTargets();
  } catch (error) {
    isConnected = false;
    availableTargets = [];
    targetsLoaded = false;
    indicator.innerHTML = '<i class="bi bi-circle-fill text-secondary"></i> <span>Not Connected</span>';

    const targetSelect = document.getElementById('targetSelect');
    targetSelect.innerHTML = '<option value="">Cannot connect to framework</option>';
    updateUI();
  }
}

// Accepts targets stored with or without a scheme, which the capture path used to choke on: a
// scope target saved as "app.example.com" threw inside new URL() and silently dropped every
// request for the whole session.
function normalizeTargetUrl(raw) {
  if (!raw) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  try {
    return new URL(/^https?:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed);
  } catch (error) {
    return null;
  }
}

async function loadURLTargets(retried) {
  const targetSelect = document.getElementById('targetSelect');

  try {
    const response = await fetchJSONWithTimeout(`${frameworkUrl}/api/scopetarget/read`, {}, 8000);
    // Expired or revoked. The framework page gives a new one if it can.
    if (response.status === 401 && extensionAuthToken && !pairingOff && !retried && (await pairFromPage()).success) {
      await loadURLTargets(true);
      return;
    }
    if (response.status === 401) {
      targetsLoaded = false;
      availableTargets = [];
      targetSelect.textContent = '';
      const authOpt = document.createElement('option');
      authOpt.value = '';
      authOpt.textContent = 'Pairing required - open Connection Settings to pair';
      targetSelect.appendChild(authOpt);
      localError = 'Sign in to Ars0n Framework in this browser and open this window again, or paste a pairing code from Account security.';
      const panel = document.getElementById('settingsPanel');
      if (panel) panel.classList.remove('d-none');
      updateUI();
      return;
    }
    if (!response.ok) throw new Error(`Failed to fetch targets: ${response.status}`);

    const allTargets = response.body;
    availableTargets = (allTargets || []).filter((t) => t.type === 'URL');

    if (availableTargets.length === 0) {
      targetsLoaded = false;
      targetSelect.textContent = '';
      const emptyOpt = document.createElement('option');
      emptyOpt.value = '';
      emptyOpt.textContent = 'No URL targets found - create one in the framework first';
      targetSelect.appendChild(emptyOpt);
      updateUI();
      return;
    }

    const previousSelection = targetSelect.value;
    targetsLoaded = true;
    targetSelect.textContent = '';
    const defaultOpt = document.createElement('option');
    defaultOpt.value = '';
    defaultOpt.textContent = '-- Select a target --';
    targetSelect.appendChild(defaultOpt);
    availableTargets.forEach((t) => {
      const targetUrl = t.scope_target || t.target || t.url || 'Unknown';
      const opt = document.createElement('option');
      opt.value = t.id || '';
      opt.setAttribute('data-url', targetUrl);
      opt.textContent = (t.other_hosts || []).length ? `${targetUrl} (${t.other_hosts.join(', ')})` : targetUrl;
      targetSelect.appendChild(opt);
    });

    // The worker notes the way of a tab from the moment it is on one of these.
    void chrome.storage.local.set({
      targetHosts: [...new Set(availableTargets.flatMap((t) => [...hostsOfTarget(t), t.sign_in_host].filter(Boolean)))],
    });

    if (previousSelection) targetSelect.value = previousSelection;

    // While recording, pin the dropdown to the session's target so the popup cannot imply a
    // different target is being captured. Either session pins it, since either can be running
    // alone.
    if (sessionState.active && sessionState.scopeTargetId) {
      targetSelect.value = sessionState.scopeTargetId;
    } else if (authState.active && authState.scopeTargetId) {
      targetSelect.value = authState.scopeTargetId;
    } else if (!targetSelect.value) {
      await refreshCurrentTab();
      const { selectedScopeTargetId } = await chrome.storage.local.get(['selectedScopeTargetId']);
      const target = chooseTarget(availableTargets, currentTab, selectedScopeTargetId);
      if (target) targetSelect.value = target.id;
    }

    if (targetSelect.value) {
      void chrome.storage.local.set({ selectedScopeTargetId: targetSelect.value });
    }

    updateUI();
  } catch (error) {
    targetsLoaded = false;
    targetSelect.textContent = '';
    const errOpt = document.createElement('option');
    errOpt.value = '';
    errOpt.textContent = `Error: ${error.message}`;
    targetSelect.appendChild(errOpt);
    updateUI();
  }
}

function updateUI() {
  const statusBadge = document.getElementById('captureStatus');
  const startBtn = document.getElementById('startCaptureBtn');
  const stopBtn = document.getElementById('stopCaptureBtn');
  const progressBar = document.getElementById('progressBar');
  const stats = sessionState.stats || {};

  if (sessionState.active) {
    statusBadge.textContent = 'Recording';
    statusBadge.className = 'badge bg-danger capturing';
    startBtn.classList.add('d-none');
    stopBtn.classList.remove('d-none');
    progressBar.style.width = '100%';
  } else {
    statusBadge.textContent = 'Idle';
    statusBadge.className = 'badge bg-secondary';
    startBtn.classList.remove('d-none');
    stopBtn.classList.add('d-none');
    progressBar.style.width = '0%';
  }

  document.getElementById('requestCount').textContent = stats.requestCount || 0;
  document.getElementById('endpointCount').textContent = stats.endpointCount || 0;
  document.getElementById('queuedCount').textContent = stats.queuedCount || 0;
  document.getElementById('bodyCount').textContent = stats.withResponseBody || 0;

  const failedRow = document.getElementById('failedRow');
  if (stats.failedCount) {
    failedRow.classList.remove('d-none');
    document.getElementById('failedCount').textContent = stats.failedCount;
  } else {
    failedRow.classList.add('d-none');
  }

  document.getElementById('recordNote').textContent = sessionState.active
    ? 'Recording the pages of your target. Go click around.'
    : 'Not recording.';

  renderScope();
  renderDeepCaptureStatus();
  renderAuthFlow();

  if (localError) {
    showError(localError);
  } else if (sessionState.lastError) {
    showError(sessionState.lastError);
  } else {
    hideError();
  }

  // The dropdown is locked while recording so the popup cannot imply a different target is being
  // captured, and unlocked again as soon as the session ends. An auth recording locks it too: it is
  // filed against a scope target just like a crawl is.
  const targetSelect = document.getElementById('targetSelect');
  targetSelect.disabled = !targetsLoaded || sessionState.active || authState.active;
  startBtn.disabled = !isConnected || !targetsLoaded;
}

async function startCapture() {
  localError = null;

  if (!isConnected) {
    localError = 'Not connected to framework. Check connection settings.';
    updateUI();
    return;
  }

  const targetSelect = document.getElementById('targetSelect');
  const selectedOption = targetSelect.options[targetSelect.selectedIndex];
  const scopeTargetId = targetSelect.value;
  const targetUrl = selectedOption && selectedOption.getAttribute('data-url');

  if (!scopeTargetId || !targetUrl) {
    localError = 'Please select a target from the dropdown';
    updateUI();
    return;
  }

  if (!(await ensurePaired())) return;

  const about = describeTab(availableTargets.find((t) => t.id === scopeTargetId), currentTab, targetScope.view);
  if (about.choice === 'signIn' && !about.decided && !scopeRulesActive) await decideHost(about.ask, 'signIn');

  const settings = { targetUrl, scopeTargetId, ...currentSettings() };

  const response = await sendToWorker({ action: 'startCapture', settings, frameworkUrl });

  if (response && response.success) {
    localError = null;
  } else {
    localError = (response && response.error) || 'Failed to start capture';
  }
  await refreshSessionState();
}

async function stopCapture() {
  localError = null;
  const response = await sendToWorker({ action: 'stopCapture' });
  await refreshSessionState();

  if (response && response.success) {
    const stats = response.stats || {};
    const statusDiv = document.getElementById('connectionStatus');
    const messageSpan = document.getElementById('connectionMessage');
    statusDiv.classList.remove('d-none', 'alert-danger', 'alert-info');
    statusDiv.classList.add('alert-secondary');
    messageSpan.innerHTML = `<i class="bi bi-check-circle-fill me-2"></i>Recording stopped. ${Number(stats.requestCount) || 0} requests recorded.`;
    setTimeout(() => statusDiv.classList.add('d-none'), 5000);
  } else {
    localError = (response && response.error) || 'Failed to stop capture';
    updateUI();
  }
}

/* ------------------------------------------------------------------ auth flow recording */

function categoryLabel(category) {
  return AUTH_CATEGORY_LABELS[category] || category || 'Login';
}

function setAuthSectionOpen(open) {
  authSectionOpen = open;
  const body = document.getElementById('authFlowBody');
  const toggle = document.getElementById('authFlowToggle');

  if (open) {
    body.classList.remove('d-none');
    toggle.classList.remove('collapsed');
  } else {
    body.classList.add('d-none');
    toggle.classList.add('collapsed');
  }
}

function renderAuthFlow() {
  const startBtn = document.getElementById('startAuthRecordingBtn');
  const stopBtn = document.getElementById('stopAuthRecordingBtn');
  const live = document.getElementById('authFlowLive');
  const nameInput = document.getElementById('authFlowName');
  const categorySelect = document.getElementById('authFlowCategory');
  const stats = authState.stats || {};

  // A recording that is already running has to be visible the moment the popup opens, or the
  // section reads as idle while traffic is being recorded. Done once, so collapsing it by hand
  // during a recording sticks.
  if (authState.active && !authSectionAutoOpened) {
    authSectionAutoOpened = true;
    setAuthSectionOpen(true);
  }

  if (authState.active) {
    startBtn.classList.add('d-none');
    stopBtn.classList.remove('d-none');
    live.classList.remove('d-none');
    nameInput.disabled = true;
    categorySelect.disabled = true;

    document.getElementById('authFlowLiveName').textContent = authState.name || 'Untitled flow';
    document.getElementById('authFlowLiveCategory').textContent = categoryLabel(authState.category);
    document.getElementById('authFlowCount').textContent = stats.requestCount || 0;

    const queuedRow = document.getElementById('authFlowQueuedRow');
    if (stats.queuedCount) {
      queuedRow.classList.remove('d-none');
      document.getElementById('authFlowQueued').textContent = stats.queuedCount;
    } else {
      queuedRow.classList.add('d-none');
    }
  } else {
    startBtn.classList.remove('d-none');
    stopBtn.classList.add('d-none');
    live.classList.add('d-none');
    nameInput.disabled = false;
    categorySelect.disabled = false;
    authSectionAutoOpened = false;
  }

  startBtn.disabled = !isConnected || !targetsLoaded;

  const errorEl = document.getElementById('authFlowError');
  const message = authError || authState.lastError;
  if (message) {
    errorEl.textContent = message;
    errorEl.classList.remove('d-none');
  } else {
    errorEl.classList.add('d-none');
  }

  const resultEl = document.getElementById('authFlowResult');
  if (authResult) {
    resultEl.textContent = authResult;
    resultEl.classList.remove('d-none');
  } else {
    resultEl.classList.add('d-none');
  }
}

async function startAuthRecording() {
  authError = null;
  authResult = null;

  if (!isConnected) {
    authError = 'Not connected to framework. Check connection settings.';
    updateUI();
    return;
  }

  const targetSelect = document.getElementById('targetSelect');
  const selectedOption = targetSelect.options[targetSelect.selectedIndex];
  const scopeTargetId = targetSelect.value;
  if (!scopeTargetId) {
    authError = 'Please select a target from the dropdown';
    updateUI();
    return;
  }

  const name = document.getElementById('authFlowName').value.trim();
  if (!name) {
    authError = 'Give the flow a name';
    updateUI();
    return;
  }

  if (!(await ensurePaired())) return;

  const category = document.getElementById('authFlowCategory').value || 'login';
  // The flow's base URL is the target's origin, not the tab's: replay resolves every step against
  // it, and the tab may well be sitting on an identity provider by the time the user stops.
  const targetUrlObj = normalizeTargetUrl(selectedOption && selectedOption.getAttribute('data-url'));

  await saveAuthFlowFields();

  const response = await sendToWorker({
    action: 'startAuthRecording',
    frameworkUrl,
    recording: {
      scopeTargetId,
      name,
      category,
      baseUrl: targetUrlObj ? targetUrlObj.origin : '',
    },
  });

  if (!response || !response.success) {
    authError = (response && response.error) || 'Failed to start recording';
  }
  await refreshAuthState();
}

async function stopAuthRecording() {
  authError = null;
  const response = await sendToWorker({ action: 'stopAuthRecording' });

  if (response && response.success) {
    const count = response.requestCount || 0;
    const plural = count === 1 ? '' : 's';
    authResult = response.authFlowId
      ? `Saved as an auth flow. ${count} request${plural} recorded.`
      : `Recording saved with ${count} request${plural}. Import it from the framework to build the flow.`;
  } else {
    authError = (response && response.error) || 'Failed to stop recording';
  }
  await refreshAuthState();
}

/* ------------------------------------------------------------------ */

function openFramework() {
  chrome.tabs.create({ url: frameworkUrl || DEFAULT_FRAMEWORK_URL });
}

function toggleSettings() {
  document.getElementById('settingsPanel').classList.toggle('d-none');
}

async function saveFrameworkUrl() {
  const urlInput = document.getElementById('frameworkUrl');
  const insecureEl = document.getElementById('allowInsecureHttp');
  const allowInsecure = Boolean(insecureEl && insecureEl.checked);
  const check = normalizePopupFrameworkUrl(urlInput.value, allowInsecure);

  if (!check.ok) {
    localError = check.error;
    updateUI();
    return;
  }
  localError = null;
  frameworkUrl = check.url;
  allowInsecureHttp = allowInsecure;
  urlInput.value = frameworkUrl;

  await chrome.storage.local.set({ frameworkUrl, allowInsecureHttp });
  const resp = await sendToWorker({ action: 'updateFrameworkUrl', frameworkUrl, allowInsecureHttp });
  if (resp && !resp.success) {
    localError = resp.error || 'Failed saving framework URL';
    updateUI();
    return;
  }

  document.getElementById('settingsPanel').classList.add('d-none');
  await checkFrameworkConnection();
  await loadScope();
}

async function pairWithFramework() {
  const codeInput = document.getElementById('pairCodeInput');
  const urlInput = document.getElementById('frameworkUrl');
  const insecureEl = document.getElementById('allowInsecureHttp');
  const allowInsecure = Boolean(insecureEl && insecureEl.checked);
  const pairCode = codeInput ? codeInput.value.trim() : '';

  if (!pairCode) {
    localError = 'Paste a 5-minute pairing code from Account security first.';
    updateUI();
    return;
  }
  const check = normalizePopupFrameworkUrl((urlInput && urlInput.value) || frameworkUrl, allowInsecure);
  if (!check.ok) {
    localError = check.error;
    updateUI();
    return;
  }

  localError = null;
  const resp = await sendToWorker({
    action: 'pairExtension',
    frameworkUrl: check.url,
    allowInsecureHttp: allowInsecure,
    pairCode,
    name: 'Chrome Extension',
  });
  if (!resp || !resp.success) {
    localError = (resp && resp.error) || 'Extension pairing failed';
    updateUI();
    return;
  }
  frameworkUrl = resp.frameworkUrl || check.url;
  allowInsecureHttp = allowInsecure;
  if (codeInput) codeInput.value = '';
  await readPairing(resp);
  await checkFrameworkConnection();
  await loadScope();
}

async function readPairing(resp) {
  const stored = await chrome.storage.local.get(['extensionAuthToken', 'extensionAuthUser']);
  extensionAuthToken = String(stored.extensionAuthToken || '').trim();
  extensionAuthUser = stored.extensionAuthUser || resp.user || null;
  pairingOff = false;
  renderPairingStatus();
}

// The framework tab where the user is signed in gives the code, so there is nothing to copy.
async function pairFromPage() {
  const resp = await sendToWorker({ action: 'pairFromPage', frameworkUrl, allowInsecureHttp, name: 'Chrome Extension' });
  if (resp && resp.success) await readPairing(resp);
  return resp || { success: false, error: '' };
}

// Before anything that writes to the framework. Without a token Chrome sends the sign-in of the framework
// page instead, which is enough to read the targets but not to start.
async function ensurePaired() {
  if (extensionAuthToken) return true;
  const resp = await pairFromPage();
  if (resp.success) return true;
  localError = resp.error || 'The extension could not connect to your account.';
  updateUI();
  return false;
}

async function unpairFromFramework() {
  await sendToWorker({ action: 'unpairExtension' });
  extensionAuthToken = '';
  extensionAuthUser = null;
  pairingOff = true;
  availableTargets = [];
  targetsLoaded = false;
  renderPairingStatus();
  await checkFrameworkConnection();
}

function openHelp(e) {
  e.preventDefault();
  chrome.tabs.create({ url: 'https://github.com/R-s0n/ars0n-framework-v2#manual-crawling' });
}

function showError(message) {
  document.getElementById('errorMessage').textContent = message;
  document.getElementById('errorAlert').classList.remove('d-none');
}

function hideError() {
  document.getElementById('errorAlert').classList.add('d-none');
}

chrome.runtime.onMessage.addListener((message) => {
  if (message && message.action === 'sessionState') {
    sessionState = message.state;
    updateUI();
  }
  if (message && message.action === 'authRecordingState' && message.state) {
    authState = message.state;
    updateUI();
  }
  return false;
});
