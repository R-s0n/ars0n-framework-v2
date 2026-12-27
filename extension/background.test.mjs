// Runs the real service worker against a stub of the chrome API and replays what the browser sends it.
// Run with: node background.test.mjs

const TARGET = '0a11ce00-e8ca-41ac-9da3-000000000001';
const FRAMEWORK = 'https://framework.example.test';

let pass = 0;
let fail = 0;
function check(label, got, want) {
  if (JSON.stringify(got) === JSON.stringify(want)) { pass++; return; }
  fail++;
  console.log(`FAIL ${label}\n    got:  ${JSON.stringify(got)}\n    want: ${JSON.stringify(want)}`);
}

/* ------------------------------------------------------------------ the browser */

const event = () => {
  const listeners = [];
  return { addListener: (fn) => listeners.push(fn), fire: (...args) => listeners.map((fn) => fn(...args)) };
};
const changed = event();
function area(name) {
  const data = {};
  return {
    data,
    setAccessLevel: async () => {},
    get: async (keys) => structuredClone(Object.fromEntries([].concat(keys).filter((k) => k in data).map((k) => [k, data[k]]))),
    set: async (patch) => {
      const changes = Object.fromEntries(Object.entries(patch).map(([k, newValue]) => [k, { oldValue: data[k], newValue }]));
      Object.assign(data, structuredClone(patch));
      changed.fire(changes, name);
    },
    remove: async (keys) => [].concat(keys).forEach((k) => delete data[k]),
  };
}
const badge = { text: '' };
globalThis.chrome = {
  storage: { session: area('session'), local: area('local'), onChanged: changed },
  alarms: { create: async () => {}, clear: async () => {}, onAlarm: event() },
  action: { setBadgeText: async ({ text }) => { badge.text = text; }, setBadgeBackgroundColor: async () => {} },
  tabs: { query: async () => [], sendMessage: async () => {}, onUpdated: event(), onRemoved: event() },
  runtime: {
    id: 'ext', sendMessage: async () => {}, onConnect: event(), onMessage: event(), onStartup: event(), onInstalled: event(),
  },
  webRequest: {
    onBeforeRequest: event(), onSendHeaders: event(), onHeadersReceived: event(), onBeforeRedirect: event(),
    onCompleted: event(), onErrorOccurred: event(),
  },
};

/* ------------------------------------------------------------------ the framework */

const framework = { token: 'good', stored: [], steps: [], uploads: 0, heartbeats: [], recording: null, replaced: '' };
globalThis.fetch = async (url, init = {}) => {
  const path = new URL(url).pathname.replace('/api', '');
  const body = init.body ? JSON.parse(init.body) : {};
  const answer = (status, value) => ({ ok: status < 300, status, json: async () => value });
  if ((init.headers || {}).Authorization !== `Bearer ${framework.token}`) {
    if (path.endsWith('/capture/batch') || path === '/auth-recording/capture') framework.uploads += 1;
    return answer(401, { message: 'token expired' });
  }
  if (path.startsWith('/scope-rules/') && framework.scope) return answer(200, framework.scope);
  if (path === '/manual-crawl/start') return answer(200, { sessionId: 's1', scopeTargetId: TARGET });
  if (path === '/manual-crawl/capture/batch') {
    framework.stored.push(...body.captures);
    return answer(200, { requestCount: framework.stored.length });
  }
  if (path === `/auth-recording/active/${TARGET}`) return answer(200, { recording: framework.recording });
  if (path === '/auth-recording/heartbeat') {
    framework.heartbeats.push(body.recording_id);
    return answer(200, { ok: true, status: body.recording_id === framework.replaced ? 'abandoned' : 'recording' });
  }
  if (path === '/auth-recording/capture') {
    framework.steps.push(...body.requests);
    return answer(200, { total: framework.steps.length, status: 'recording' });
  }
  return answer(200, {});
};
console.warn = console.error = () => {};
const log = console.log;
console.log = (...args) => (/^\[(MANUAL|AUTH)/.test(String(args[0])) ? undefined : log(...args));

await chrome.storage.local.set({ frameworkUrl: FRAMEWORK, extensionAuthToken: 'good' });
await import('./background.js');

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(condition, ms = 8000) {
  for (const end = Date.now() + ms; Date.now() < end; await wait(25)) if (await condition()) return true;
  return false;
}
const popup = (message) => new Promise((resolve) => {
  chrome.runtime.onMessage.fire(message, { id: 'ext' }, resolve);
});
const page = (message, url) => new Promise((resolve) => {
  chrome.runtime.onMessage.fire(message, { id: 'ext', tab: { id: 1 }, frameId: 0, url }, resolve);
});

const headers = (map) => Object.entries(map).map(([name, value]) => ({ name, value }));
let nextRequest = 1;
// hops: [url, method, status, responseHeaders, statusLine]; every hop but the last one redirects to the next.
function browse(hops, formData) {
  const requestId = String(nextRequest++);
  hops.forEach(([url, method, statusCode, responseHeaders, statusLine], i) => {
    const base = { requestId, url, method, tabId: 1, type: 'main_frame' };
    const answer = { ...base, statusCode, statusLine: statusLine || `HTTP/1.1 ${statusCode} X`, responseHeaders: headers(responseHeaders || {}) };
    chrome.webRequest.onBeforeRequest.fire({ ...base, requestBody: i === 0 && formData ? { formData } : null });
    if (!statusLine) {
      chrome.webRequest.onSendHeaders.fire({ ...base, requestHeaders: headers({ 'X-Hop': String(i) }) });
      chrome.webRequest.onHeadersReceived.fire(answer);
    }
    if (i < hops.length - 1) chrome.webRequest.onBeforeRedirect.fire({ ...answer, redirectUrl: hops[i + 1][0] });
    else chrome.webRequest.onCompleted.fire(answer);
  });
}
const queued = async () => ((await chrome.storage.session.get(['crawlQueue'])).crawlQueue || []);
const state = async () => (await popup({ action: 'getSessionState' })).state;
const authState = async () => (await popup({ action: 'getAuthRecordingState' })).state;
const row = (c) => [c.method, c.url, c.statusCode];

/* ------------------------------------------------------------------ a crawl */

const APP = 'https://app.example.test';
const started = await popup({
  action: 'startCapture', frameworkUrl: FRAMEWORK,
  settings: { scopeTargetId: TARGET, targetUrl: APP, includeSubdomains: false },
});
check('the crawl starts', started.success, true);

browse([
  [`${APP}/login`, 'POST', 302, { Location: '/me', 'Set-Cookie': 'sid=1' }],
  [`${APP}/me`, 'GET', 200, { 'Content-Type': 'text/html' }],
], { user: ['a'], password: ['b'] });
browse([[`${APP}/sso`, 'GET', 302, { Location: 'https://idp.example.org/start' }], ['https://idp.example.org/start', 'GET', 200]]);
browse([[`http://app.example.test/old`, 'GET', 307, {}, 'HTTP/1.1 307 Internal Redirect'], [`${APP}/old`, 'GET', 200]]);
await until(() => framework.stored.length >= 4);

const byPath = (path) => framework.stored.filter((c) => new URL(c.url).pathname === path);
check('every hop is stored once', framework.stored.map(row), [
  ['POST', `${APP}/login`, 302], ['GET', `${APP}/me`, 200], ['GET', `${APP}/sso`, 302], ['GET', `${APP}/old`, 200],
]);
check('the login keeps its cookie', byPath('/login')[0].responseHeaders['set-cookie'], 'sid=1');
check('and its password', byPath('/login')[0].postData, 'user=a&password=b');
check('the page after it has its own headers', byPath('/me')[0].headers['x-hop'], '1');
check('a redirect out of scope says where it went', byPath('/sso')[0].responseHeaders.location, 'https://idp.example.org/start');

/* ------------------------------------------------------------------ scope rules */

const rule = (canonical, more) => ({ id: canonical, canonical, enabled: true, ...more });
framework.scope = { rules: [rule('!/logout')], inherited_rules: [rule('!app.example.test/admin', { level: 1 })] };
await popup({ action: 'refreshScopeRules' });
browse([[`${APP}/Logout?next=/`, 'GET', 200]]);
browse([[`${APP}/admin/users`, 'GET', 200]]);
browse([[`${APP}/after-rules`, 'GET', 200]]);
await until(() => byPath('/after-rules').length > 0);
check('denied paths are not recorded, and the host list still holds without an allow rule',
  [byPath('/Logout').length, byPath('/admin/users').length], [0, 0]);
check('a host with a denied path is not offered as one to add', (await state()).observedOutOfScope['app.example.test'], undefined);
framework.scope = { rules: [] };
await popup({ action: 'refreshScopeRules' });

/* ------------------------------------------------------------------ the token stops working */

framework.token = 'renewed';
browse([[`${APP}/after-1`, 'GET', 200]]);
await until(async () => (await state()).pairAgain);
browse([[`${APP}/after-2`, 'GET', 200]]);
await wait(4500);
check('nothing is thrown away', (await queued()).map((c) => new URL(c.url).pathname), ['/after-1', '/after-2']);
check('the badge asks for a new pairing', badge.text, 'PAIR');
check('and the popup says why', (await state()).lastError.startsWith('Pairing expired'), true);
check('refused uploads are not repeated for every request', framework.uploads, 1);

await chrome.storage.local.set({ extensionAuthToken: 'renewed' });
await until(() => byPath('/after-2').length > 0);
check('a new pairing sends what waited', [byPath('/after-1').length, byPath('/after-2').length, (await queued()).length], [1, 1, 0]);
check('the badge is back', badge.text, 'REC');
await popup({ action: 'stopCapture' });

/* ------------------------------------------------------------------ a recording opened in the framework */

const join = { action: 'joinAuthRecording', scopeTargetId: TARGET };
framework.recording = { id: 'r1', name: 'login', category: 'login', base_url: APP };
check('another site gets no recording and no reason', await page(join, 'https://evil.example.org/x'), { success: false });
check('and nothing was joined', (await authState()).active, false);

check('the framework page is joined at once', await page(join, `${FRAMEWORK}/`), { success: true, joined: true });
check('the framework hears from the recorder', framework.heartbeats, ['r1']);
check('it records', [(await authState()).active, (await authState()).recordingId, badge.text], [true, 'r1', 'AUTH']);

framework.recording = { id: 'r2', name: 'login again', category: 'login', base_url: APP };
await page(join, `${FRAMEWORK}/`);
check('a newer recording replaces the old one', (await authState()).recordingId, 'r2');

framework.token = 'third';
browse([[`${APP}/login`, 'POST', 200]], { user: ['a'] });
await until(async () => badge.text === 'PAIR');
const refusedStop = await popup({ action: 'stopAuthRecording' });
check('Stop does not throw unsent steps away', [refusedStop.success, /1 step/.test(refusedStop.error)], [false, true]);
await chrome.storage.local.set({ extensionAuthToken: 'third' });
await until(() => framework.steps.length > 0);
check('they are sent after a new pairing', framework.steps.map((s) => s.url), [`${APP}/login`]);

framework.replaced = 'r2';
framework.recording = null;
await page({ action: 'joinAuthRecording', scopeTargetId: 'not-an-id' }, `${FRAMEWORK}/`);
chrome.runtime.onConnect.fire({
  name: 'ars0n-keepalive', postMessage: () => {}, onDisconnect: event(),
  onMessage: { addListener: (fn) => { chrome.pingWorker = () => fn({ action: 'ping' }); } },
});
const realNow = Date.now;
Date.now = () => realNow() + 60000; // the next heartbeat is due
chrome.pingWorker();
await until(async () => !(await authState()).active);
Date.now = realNow;
check('a replaced recording stops', (await authState()).active, false);
check('and says so', /a newer one was started/.test((await authState()).lastError || ''), true);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
