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

const framework = {
  token: 'good', stored: [], steps: [], uploads: 0, heartbeats: [], recording: null, replaced: '',
  // The scope: what GET /manual-crawl/hosts/{id} and GET /scope-rules/{id} answer.
  boundary: { host: 'app.example.test', www_host: 'www.app.example.test', domain: 'example.test', whole_domain: false, rules_decide: false },
  hosts: [], rules: { rules: [] }, version: 'v1', scopeStatus: 200, scopeReads: 0,
  anonymous: 0, decisions: [], sessions: 0, observed: [], stopped: null, beats: 0,
};
globalThis.fetch = async (url, init = {}) => {
  const path = new URL(url).pathname.replace('/api', '');
  const body = init.body ? JSON.parse(init.body) : {};
  const answer = (status, value) => ({ ok: status < 300, status, json: async () => value });
  if (path === '/auth/extension/exchange') {
    if (body.pair_code !== 'code-1') return answer(400, { message: 'invalid code' });
    return answer(200, { token: framework.token, token_prefix: 'ars0n_ext_1', scopes: [], user: { email: 'a@example.test', display_name: 'A' } });
  }
  if (!(init.headers || {}).Authorization) framework.anonymous += 1;
  if ((init.headers || {}).Authorization !== `Bearer ${framework.token}`) {
    if (path.endsWith('/capture/batch') || path === '/auth-recording/capture') framework.uploads += 1;
    return answer(401, { message: 'token expired' });
  }
  if (path.startsWith('/scope-rules/')) return answer(200, framework.rules);
  if (path === `/manual-crawl/hosts/${TARGET}` && init.method === 'POST') {
    framework.decisions.push(body);
    const outcomes = body.hosts.filter((host) => host.includes('.')).map((host) => framework.decide(host, body));
    return answer(200, { hosts: outcomes, not_accepted: body.hosts.filter((host) => !host.includes('.')) });
  }
  if (path === `/manual-crawl/hosts/${TARGET}`) {
    framework.scopeReads += 1;
    if (framework.scopeStatus !== 200) return answer(framework.scopeStatus, { error: 'scope_unreadable', message: 'The scope of this target could not be read.' });
    return answer(200, { hosts: framework.hosts, boundary: framework.boundary, scope_version: framework.version });
  }
  if (path === '/manual-crawl/start') {
    framework.sessions += 1;
    return answer(200, { sessionId: `s${framework.sessions}`, scopeTargetId: TARGET });
  }
  if (path === '/manual-crawl/heartbeat') {
    framework.beats += 1;
    return answer(200, { success: true, scopeVersion: framework.version });
  }
  if (path === '/manual-crawl/stop') {
    framework.stopped = body;
    return answer(200, {});
  }
  if (path === '/manual-crawl/capture/batch') {
    framework.stored.push(...body.captures);
    framework.observed.push(body.observedOutOfScope);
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
// Keeps one row per decided host, as the framework does.
framework.decide = (host, body) => {
  framework.hosts = framework.hosts.filter((h) => h.host !== host);
  framework.version += '+';
  const same = host.endsWith('.example.test');
  if (body.clear) {
    if (same) framework.hosts.push({ host, state: 'waiting', in_scope: false, decided: false, same_domain: true, requests: 1 });
    return { host, state: 'waiting', in_scope: false, reason: 'nobody allowed it yet' };
  }
  const state = body.auth_host ? 'sign_in' : 'allowed';
  framework.hosts.push({ host, state, in_scope: Boolean(body.in_scope), auth_host: Boolean(body.auth_host), decided: true, same_domain: same });
  return { host, state, in_scope: Boolean(body.in_scope) };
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
function browse(hops, formData, more) {
  const requestId = String(nextRequest++);
  hops.forEach(([url, method, statusCode, responseHeaders, statusLine], i) => {
    const base = { requestId, url, method, tabId: 1, type: 'main_frame', ...more };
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
// Lets the keepalive alarm send the next crawl heartbeat, which is not due yet by the clock.
let ahead = 0;
const clock = Date.now;
Date.now = () => clock() + ahead;
async function beat() {
  const before = framework.beats;
  ahead += 60000;
  chrome.alarms.onAlarm.fire({ name: 'ars0n-crawl-keepalive' });
  await until(() => framework.beats > before);
}

/* ------------------------------------------------------------------ a crawl */

const APP = 'https://app.example.test';
const start = () => popup({
  action: 'startCapture', frameworkUrl: FRAMEWORK, settings: { scopeTargetId: TARGET, targetUrl: APP, captureStatic: true },
});

framework.scopeStatus = 500;
const unread = await start();
check('without a scope there is no recording', [unread.success, unread.error, framework.sessions, (await state()).active],
  [false, 'The scope of this target could not be read.', 0, false]);
framework.scopeStatus = 200;

const { boundary } = framework;
framework.boundary = undefined;
await chrome.storage.local.set({ extraHostsByTarget: { [TARGET]: ['api.example.net', 'off.example.net'], other: ['x.example.net'] } });
check('an older framework is told apart', [(await start()).error.startsWith('Update the framework.'), framework.sessions, framework.decisions], [true, 0, []]);
framework.boundary = boundary;

framework.hosts = [{ host: 'off.example.net', state: 'off', in_scope: false, decided: true }];
check('the crawl starts', (await start()).success, true);
check('hosts kept by an older version are sent, unless the framework knows better', framework.decisions.map((d) => [d.hosts, d.in_scope]), [[['api.example.net'], true]]);
check('and leave the browser', chrome.storage.local.data.extraHostsByTarget, { other: ['x.example.net'] });
framework.decisions = [];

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
check('a redirect is not a page', framework.stored.map((c) => c.pageOpened), [false, true, false, true]);

/* ------------------------------------------------------------------ pages */

const API = 'https://api.example.test';
browse([[`${API}/widget`, 'GET', 200]], null, { type: 'sub_frame', frameType: 'sub_frame' });
browse([[`${API}/data`, 'GET', 200]], null, { type: 'xmlhttprequest', frameType: 'outermost_frame' });
browse([[`${API}/guessed`, 'GET', 200]], null, { frameType: 'outermost_frame', documentLifecycle: 'prerender' });
await until(() => byPath('/guessed').length > 0);
check('the whole domain is recorded, and a frame, a request or a preload is no page',
  ['/widget', '/data', '/guessed'].map((path) => byPath(path).map((c) => c.pageOpened)), [[false], [false], [false]]);
chrome.tabs.onUpdated.fire(1, { url: `${API}/other` });
chrome.tabs.onUpdated.fire(1, { url: `${API}/guessed#top` });
chrome.tabs.onUpdated.fire(1, { url: `${API}/guessed` });
await until(() => byPath('/guessed').length > 1);
check('a preloaded page counts once the tab shows it', byPath('/guessed').map((c) => c.pageOpened), [false, true]);

/* ------------------------------------------------------------------ decisions */

const readScope = () => popup({ action: 'getTargetScope', scopeTargetId: TARGET });
const decide = (host, decision) => popup({ action: 'decideHost', scopeTargetId: TARGET, host, decision });
check('a page cannot decide', await page({ action: 'decideHost', scopeTargetId: TARGET, host: 'a.example.test', decision: 'allow' }, APP),
  { success: false, error: 'Unauthorized message sender' });

browse([['https://partner.example.org/a', 'GET', 200]]);
browse([['https://off.example.net/a', 'GET', 200]]);
await until(async () => (await state()).observedOutOfScope['partner.example.org']);
check('a host that is not recorded is offered, one that is off is not', (await state()).observedOutOfScope, { 'idp.example.org': 1, 'partner.example.org': 1 });
browse([[`${APP}/tick`, 'GET', 200]]);
await until(() => byPath('/tick').length > 0);
check('the framework hears of both with the next batch', framework.observed.at(-1), { 'idp.example.org': 1, 'partner.example.org': 1, 'off.example.net': 1 });

const allowed = await decide('partner.example.org', 'allow');
check('allowing a host is stored in the framework', framework.decisions.at(-1), { hosts: ['partner.example.org'], in_scope: true });

await chrome.storage.local.set({ targetHosts: ['app.example.test'] });
browse([[`${APP}/private`, 'GET', 302], ['https://login.example.test/idp/SSO', 'GET', 200]], null, { tabId: 3 });
await until(() => framework.decisions.at(-1).auth_host);
check('the host the target sends you to for signing in is not opened for tools', framework.decisions.at(-1),
  { hosts: ['login.example.test'], in_scope: false, auth_host: true, auth_reason: 'marked in the browser extension' });
await chrome.storage.local.set({ targetHosts: [] });

check('and the popup gets the new scope', [allowed.success, allowed.note, allowed.scope.inScope.map((h) => h.host)],
  [true, '', ['api.example.net', 'partner.example.org']]);
check('the host is no longer offered', (await state()).observedOutOfScope, { 'idp.example.org': 1 });
await decide('idp.example.org', 'signIn');
check('sign-in only opens nothing for tools', [framework.decisions.at(-1).in_scope, framework.decisions.at(-1).auth_host], [false, true]);
browse([['https://partner.example.org/b', 'GET', 200]]);
browse([['https://idp.example.org/token', 'POST', 200]]);
await until(() => byPath('/b').length > 0 && byPath('/token').length > 0);
check('both are recorded from now on', [byPath('/b').length, byPath('/token').length], [1, 1]);
await decide('partner.example.org', 'undo');
check('undo clears the decision', framework.decisions.at(-1), { hosts: ['partner.example.org'], clear: true });
check('what the framework cannot use is said', (await decide('nonsense', 'allow')).note, '"nonsense" is not a usable host name.');

/* ------------------------------------------------------------------ the scope changes in the framework */

let reads = framework.scopeReads;
await beat();
await wait(50);
check('an unchanged scope is not read again', framework.scopeReads, reads);
framework.hosts = [{ host: 'late.example.net', state: 'allowed', in_scope: true, decided: true }];
framework.version = 'v2';
await beat();
await until(async () => (await state()).scopeVersion === 'v2');
browse([['https://late.example.net/x', 'GET', 200]]);
await until(() => byPath('/x').length > 0);
check('a change elsewhere reaches the recording', byPath('/x').length, 1);

framework.scopeStatus = 500;
framework.version = 'v3';
await beat();
await until(async () => (await state()).scopeError);
browse([['https://late.example.net/y', 'GET', 200]]);
await until(() => byPath('/y').length > 0);
check('a scope that cannot be read again leaves the last one in force, and says so',
  [byPath('/y').length, (await state()).scopeError, (await readScope()).success],
  [1, 'The scope of this target could not be read. Until then the last known scope is used.', false]);
framework.scopeStatus = 200;
await beat();
await until(async () => !(await state()).scopeError);
check('until it can', [(await state()).scopeError, (await state()).scopeVersion], [null, 'v3']);

/* ------------------------------------------------------------------ scope rules */

const rule = (canonical, more) => ({ id: canonical, canonical, enabled: true, ...more });
framework.rules = { rules: [rule('!/logout')], inherited_rules: [rule('!app.example.test/admin', { level: 1 })] };
framework.version = 'v4';
await readScope();
browse([[`${APP}/Logout?next=/`, 'GET', 200]]);
browse([[`${APP}/admin/users`, 'GET', 200]]);
browse([[`${APP}/after-rules`, 'GET', 200]]);
await until(() => byPath('/after-rules').length > 0);
check('denied paths are not recorded, and the domain still is without an allow rule',
  [byPath('/Logout').length, byPath('/admin/users').length], [0, 0]);
check('a host with a denied path is not offered as one to add', (await state()).observedOutOfScope['app.example.test'], undefined);
framework.rules = { rules: [] };
framework.version = 'v5';
await readScope();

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
browse([['https://last.example.org/z', 'GET', 200]]);
await wait(20);
await popup({ action: 'stopCapture' });
check('Stop sends what was seen in the last seconds', framework.stopped.observedOutOfScope['last.example.org'], 1);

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

/* ------------------------------------------------------------------ the way of a tab */


const trailOf = async (tabId) => (await popup({ action: 'getTabTrail', tabId })).trail;
const IP = 'https://203.0.113.123';
browse([['https://news.example.org/', 'GET', 200]], null, { tabId: 7 });
browse([[`${IP}/`, 'GET', 200]], null, { tabId: 8 });
check('nothing is noted before there are targets', [await trailOf(7), await trailOf(8)], [[], []]);
await chrome.storage.local.set({ targetHosts: ['203.0.113.123', 'portal.northwind.example'] });
browse([['https://news.example.org/', 'GET', 200]], null, { tabId: 7 });
browse([[`${IP}/`, 'GET', 302], ['https://login.northwind.example/idp', 'GET', 200]], null, { tabId: 8 });
browse([['https://cdn.example.org/a.js', 'GET', 200]], null, { tabId: 8, type: 'script' });
browse([['https://portal.northwind.example/home', 'GET', 200]], null, { tabId: 8 });
check('each hop of a redirect counts, what a page loads does not', await trailOf(8), ['203.0.113.123', 'login.northwind.example', 'portal.northwind.example']);
check('a tab that was on no target has no way', await trailOf(7), []);
check('a page cannot ask', await page({ action: 'getTabTrail', tabId: 8 }, APP), { success: false, error: 'Unauthorized message sender' });
check('it was only written down, no recording is running', framework.decisions.filter((d) => d.hosts[0] === 'login.northwind.example'), []);
chrome.tabs.onRemoved.fire(8);
check('a closed tab is forgotten', await trailOf(8), []);

/* ------------------------------------------------------------------ pairing through the framework page */

if ((await state()).active) await popup({ action: 'stopCapture' });
await popup({ action: 'unpairExtension' });
check('Disconnect holds until the user pairs again', [chrome.storage.local.data.extensionAuthToken, chrome.storage.local.data.pairingOff], [undefined, true]);
framework.anonymous = 0;
const unpaired = await start();
check('without a token nothing is started, and the reason is clear', [unpaired.success, /not connected to your account/.test(unpaired.error || ''), framework.anonymous], [false, true, 0]);

const pair = () => popup({ action: 'pairFromPage', frameworkUrl: FRAMEWORK });
const asked = [];
let answers = {};
let openTabs = [];
chrome.tabs.query = async () => openTabs;
chrome.tabs.sendMessage = async (id, message) => {
  if (message.action !== 'createPairCode') return undefined;
  asked.push(id);
  if (!(id in answers)) throw new Error('Could not establish connection. Receiving end does not exist.');
  return answers[id];
};
check('a page cannot start it', await page({ action: 'pairFromPage', frameworkUrl: FRAMEWORK }, `${FRAMEWORK}/`), { success: false, error: 'Unauthorized message sender' });
openTabs = [{ id: 21, active: true, url: 'https://framework.example.test.evil.example/' }];
check('no framework tab', [/not connected to your account/.test((await pair()).error), asked], [true, []]);
openTabs.push({ id: 22, active: false, url: `${FRAMEWORK}/#/url` });
check('a tab from before the extension was loaded', (await pair()).error, 'Reload the Ars0n Framework page once, then try again.');
answers = { 22: { error: 'Sign in to Ars0n Framework first, then try again.' } };
check('not signed in', (await pair()).error, 'Sign in to Ars0n Framework first, then try again.');
asked.length = 0;
openTabs.push({ id: 23, url: `${FRAMEWORK}/`, active: true });
answers = { 22: { error: 'x' }, 23: { pairCode: 'code-1' } };
const paired = await pair();
check('the tab in front hands over the code', [paired.success, asked, chrome.storage.local.data.extensionAuthToken], [true, [23], framework.token]);
check('and the extension is on again', 'pairingOff' in chrome.storage.local.data, false);

await popup({ action: 'unpairExtension' });
framework.recording = { id: 'r3', name: 'login', category: 'login', base_url: APP };
check('a login recording that the framework page starts connects it too', [(await page(join, `${FRAMEWORK}/`)).joined, chrome.storage.local.data.extensionAuthToken], [true, framework.token]);
framework.recording = null;
await popup({ action: 'stopAuthRecording' });

/* ------------------------------------------------------------------ Open target */

const calls = [];
const tabs = new Map();
chrome.debugger = {
  onEvent: event(), onDetach: event(),
  attach: async ({ tabId }) => { calls.push(`attach ${tabId}`); }, detach: async () => {}, sendCommand: async () => ({}),
};
chrome.tabs.query = async () => [...tabs].map(([id, url]) => ({ id, url })).filter((t) => t.url.startsWith('http'));
chrome.tabs.get = async (id) => ({ id, url: tabs.get(id) });
chrome.tabs.create = async ({ url }) => { calls.push(`create ${url}`); tabs.set(31, url); return { id: 31 }; };
chrome.tabs.update = async (id, { url }) => { calls.push(`go ${id} ${url}`); tabs.set(id, url); };
const openTarget = (more, from = `${FRAMEWORK}/`) => page({ action: 'openTarget', url: `${APP}/`, scopeTargetId: TARGET, until: Date.now() + 1000, ...more }, from);

check('without a recording the page opens the tab itself', await openTarget(), { success: true, opened: false });
const deep = await popup({ action: 'startCapture', frameworkUrl: FRAMEWORK, settings: { scopeTargetId: TARGET, targetUrl: APP, captureStatic: true, deepCapture: true } });
check('it records with deep capture', [deep.success, (await state()).deepCapture.enabled], [true, true]);
check('another site cannot open tabs', await openTarget({}, 'https://evil.example.org/'), { success: false });
check('another target, a host out of scope and a script address are left to the page', [
  (await openTarget({ scopeTargetId: 'other' })).opened,
  (await openTarget({ url: 'https://elsewhere.example.org/' })).opened,
  (await openTarget({ url: 'javascript:alert(1)' })).opened,
], [false, false, false]);
check('too late: the page has opened it already', (await openTarget({ until: Date.now() - 1 })).opened, false);
check('so no tab yet', calls, []);
check('the target of the recording', (await openTarget()).opened, true);
await until(() => calls.length === 3);
check('is opened empty, connected, and only then sent to the page', calls, ['create about:blank', 'attach 31', `go 31 ${APP}/`]);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
