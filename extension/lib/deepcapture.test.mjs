// Tests for deep capture's response body handling.
//
// Deep capture is the ONLY source that sees an <img>, <video> or @font-face load: those are not
// fetch or XHR, so the page hook never observes them, and webRequest never carries a body. If an
// IDOR that answers with another user's photo is to be provable from the capture table, the bytes
// have to be taken here, which is why this path has its own suite.
//
// Run with: node lib/deepcapture.test.mjs

import { readFileSync } from 'node:fs';

let pass = 0;
let fail = 0;
const failures = [];

function check(label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (ok) pass++;
  else {
    fail++;
    failures.push(`${label}\n    got:  ${JSON.stringify(got)}\n    want: ${JSON.stringify(want)}`);
  }
}
const section = (name) => console.log(`\n--- ${name} ---`);

/* ------------------------------------------------------------------ the permission */

// Chrome drops "debugger" when it is listed as optional, with nothing but a line on the extensions
// page. Deep capture then cannot be switched on at all, so this has to be a normal permission.
section('Chrome gives the extension its debugger permission');
{
  const manifest = JSON.parse(readFileSync(new URL('../manifest.json', import.meta.url), 'utf8'));
  check('listed as a normal permission', manifest.permissions.includes('debugger'), true);
  check('not listed as optional', (manifest.optional_permissions || []).includes('debugger'), false);
}

/* ------------------------------------------------------------------ chrome stub */

const eventListeners = [];
let responseBodyReply = null;

globalThis.chrome = {
  debugger: {
    onEvent: { addListener: (fn) => eventListeners.push(fn) },
    onDetach: { addListener: () => {} },
    attach: async () => {},
    detach: async () => {},
    sendCommand: async (target, method) => {
      if (method === 'Network.getResponseBody') {
        if (!responseBodyReply) throw new Error('no body retained');
        return responseBodyReply;
      }
      if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'top' } } };
      return {};
    },
  },
};

const {
  configureDeepCapture,
  finishPages,
  attachToTab,
  getAttachedTabs,
  syncAttachments,
} = await import('./deepcapture.js');
const { isTextualMime, buildMediaBlob, base64ToBytes, MEDIA_BODY_MAX_BYTES } = await import('./scope.js');

const captured = [];
let config = {};

configureDeepCapture({
  onCapture: (record) => captured.push(record),
  getConfig: async () => config,
});

await attachToTab(1);

function baseConfig(overrides) {
  return {
    active: true,
    captureResponseBodies: true,
    captureMediaBodies: true,
    maxMediaBytes: MEDIA_BODY_MAX_BYTES,
    inScope: () => true,
    isTextualMime,
    base64ToBytes,
    buildMediaBlob,
    truncate: (body) => ({ body: String(body || ''), truncated: false }),
    ...overrides,
  };
}

// Drives one request from requestWillBeSent to loadingFinished, the way the debugger does.
async function runRequest({ url, mimeType, body, base64Encoded, type = 'Image', frameId = 'top', status = 200, headers = {} }) {
  captured.length = 0;
  responseBodyReply = body === null ? null : { body, base64Encoded: Boolean(base64Encoded) };
  const fire = async (method, params) => {
    for (const listener of eventListeners) listener({ tabId: 1 }, method, params);
    // routeEvent is async and fire-and-forget; let its microtasks drain.
    await new Promise((resolve) => setTimeout(resolve, 5));
  };
  await fire('Network.requestWillBeSent', {
    requestId: 'r1',
    request: { url, method: 'GET', headers },
    type,
    frameId,
  });
  await fire('Network.responseReceived', {
    requestId: 'r1',
    response: { status, headers: { 'content-type': mimeType }, mimeType },
    type,
  });
  await fire('Network.loadingFinished', { requestId: 'r1' });
  return captured[0] || {};
}

/* ------------------------------------------------------------------ tests */

section('deep capture: an <img> load keeps the bytes of the photo');
{
  config = baseConfig();
  const wire = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff]);
  const base64 = Buffer.from(wire).toString('base64');
  const record = await runRequest({
    url: 'https://app.example.com/avatar/other-user.png',
    mimeType: 'image/png',
    body: base64,
    base64Encoded: true,
  });
  check('the request is recorded', record.url, 'https://app.example.com/avatar/other-user.png');
  check('a blob is attached', Boolean(record.responseBodyBlob), true);
  check('the wire size is recorded', (record.responseBodyBlob || {}).bytes, wire.length);
  check('not capped', (record.responseBodyBlob || {}).capped, false);
  check(
    'every byte of the photo is recoverable',
    Array.from(base64ToBytes((record.responseBodyBlob || {}).base64 || '')),
    Array.from(wire)
  );
  check('the text body stays empty; media is not text', record.responseBody, '');
}

// image/svg+xml carries an image/ type but IS text, so isTextualMime treats it as text and it never
// reaches the blob path. That matters because an SVG is a place script hides and a blob is not
// greppable.
section('deep capture: an SVG is stored as readable text, not as a blob');
{
  config = baseConfig();
  const svg = '<svg onload="alert(1)"></svg>';
  const record = await runRequest({
    url: 'https://app.example.com/icon.svg',
    mimeType: 'image/svg+xml',
    body: svg,
    base64Encoded: false,
  });
  check('stored as text', record.responseBody, svg);
  check('no blob needed', record.responseBodyBlob, null);
}

section('deep capture: an oversized media body is capped and flagged');
{
  config = baseConfig({ maxMediaBytes: 16 });
  const wire = new Uint8Array(64).fill(7);
  const record = await runRequest({
    url: 'https://app.example.com/clip.webm',
    mimeType: 'video/webm',
    body: Buffer.from(wire).toString('base64'),
    base64Encoded: true,
  });
  const blob = record.responseBodyBlob || {};
  check('capped', blob.capped, true);
  check('wire size is the real size, not the stored size', blob.bytes, 64);
  check('stored bytes stop at the cap', base64ToBytes(blob.base64 || '').length, 16);
}

section('deep capture: media capture can be switched off');
{
  config = baseConfig({ captureMediaBodies: false });
  const record = await runRequest({
    url: 'https://app.example.com/logo.png',
    mimeType: 'image/png',
    body: 'AAAA',
    base64Encoded: true,
  });
  check('no blob', record.responseBodyBlob, null);
  check('but the request is still recorded', record.url, 'https://app.example.com/logo.png');
}

// A non-media binary payload still goes down the text path as base64, unchanged by this work.
section('deep capture: a binary non-media body is still kept as prefixed base64');
{
  config = baseConfig();
  const record = await runRequest({
    url: 'https://app.example.com/export.zip',
    mimeType: 'application/zip',
    body: 'UEsDBA==',
    base64Encoded: true,
  });
  check('kept as base64 text', record.responseBody, 'base64,UEsDBA==');
  check('no blob', record.responseBodyBlob, null);
}

section('deep capture: a page in the tab is told from a page in a frame');
{
  config = baseConfig();
  const page = { url: 'https://app.example.com/', mimeType: 'text/html', body: '<p>hi</p>', type: 'Document' };
  check('the tab', (await runRequest(page)).pageOpened, true);
  check('a frame', (await runRequest({ ...page, frameId: 'inner' })).pageOpened, false);
  check('a redirect', (await runRequest({ ...page, status: 302 })).pageOpened, false);
  check('a preload', (await runRequest({ ...page, headers: { 'Sec-Purpose': 'prefetch' } })).pageOpened, false);
  check('an image', (await runRequest({ ...page, type: 'Image' })).pageOpened, false);
}

const fireAt = async (tabId, method, params) => {
  for (const listener of eventListeners) listener({ tabId }, method, params);
  await new Promise((resolve) => setTimeout(resolve, 5));
};
const document = (url, more) => ({ requestId: 'd1', request: { url, method: 'GET', headers: {} }, type: 'Document', frameId: 'top', ...more });
const html = { requestId: 'd1', response: { status: 200, headers: {}, mimeType: 'text/html' }, type: 'Document' };

section('a redirect that leaves the scope does not get the page of the other host');
{
  config = baseConfig({ inScope: (url) => new URL(url).hostname === 'app.example.com' });
  captured.length = 0;
  responseBodyReply = { body: '<form>sign in</form>', base64Encoded: false };
  await fireAt(1, 'Network.requestWillBeSent', document('https://app.example.com/account'));
  await fireAt(1, 'Network.requestWillBeSent', document('https://login.example.org/', { redirectResponse: { status: 302, url: 'https://app.example.com/account' } }));
  await fireAt(1, 'Network.responseReceived', html);
  await fireAt(1, 'Network.loadingFinished', { requestId: 'd1' });
  check('nothing is recorded here', captured, []);
}

section('a page that Chrome reports while the connection is still being made');
{
  config = baseConfig();
  captured.length = 0;
  responseBodyReply = { body: '<p>first</p>', base64Encoded: false };
  const send = chrome.debugger.sendCommand;
  let connected;
  chrome.debugger.sendCommand = (target, method) => (method === 'Network.enable' ? new Promise((resolve) => { connected = resolve; }) : send(target, method));
  const attaching = attachToTab(2);
  await new Promise((resolve) => setTimeout(resolve, 5));
  await fireAt(2, 'Network.requestWillBeSent', document('https://app.example.com/'));
  connected({});
  await attaching;
  await fireAt(2, 'Network.responseReceived', html);
  await fireAt(2, 'Network.loadingFinished', { requestId: 'd1' });
  check('is complete', captured.map((c) => [c.url, c.responseBody]), [['https://app.example.com/', '<p>first</p>']]);
  chrome.debugger.sendCommand = async () => { throw new Error('refused'); };
  check('a tab that refuses is not counted', [(await attachToTab(3)).ok, getAttachedTabs()], [false, [1, 2]]);
  chrome.debugger.sendCommand = send;
}

// The page that a sign-in answers with sends itself on at once, and Chrome forgets its content then.
section('a page that the tab leaves at once');
{
  config = baseConfig();
  const send = chrome.debugger.sendCommand;
  const base64 = (text) => Buffer.from(text).toString('base64');
  const from = async (url, requestId, frameId = 'top') => {
    await fireAt(1, 'Network.requestWillBeSent', { ...document(url), requestId, frameId });
    await fireAt(1, 'Network.responseReceived', { ...html, requestId, frameId });
  };
  const seen = () => captured.map((c) => [new URL(c.url).pathname, c.responseBody]);

  // Still loading: Chrome hands over what it has, then the rest as it arrives.
  captured.length = 0;
  chrome.debugger.sendCommand = async (target, method) => {
    if (method === 'Network.streamResourceContent') return { bufferedData: base64('<form>\u00e9').slice(0, 8) };
    if (method === 'Network.getResponseBody') throw new Error('No resource with given identifier found');
    return send(target, method);
  };
  await from('https://app.example.com/reply', 'p1');
  await fireAt(1, 'Network.dataReceived', { requestId: 'p1', data: Buffer.from('<form>\u00e9').subarray(6, 7).toString('base64') });
  await fireAt(1, 'Network.dataReceived', { requestId: 'p1', data: Buffer.from('<form>\u00e9').subarray(7).toString('base64') });
  await from('https://app.example.com/frame', 'p2', 'inner');
  check('a page in a frame does not end it', seen(), []);
  await from('https://app.example.com/next', 'p3');
  check('it is stored when the next page arrives, also with a letter split in two', seen(), [['/reply', '<form>\u00e9']]);
  await finishPages();
  check('the rest is stored when the recording ends', seen().map(([path]) => path).sort(), ['/frame', '/next', '/reply']);
  await fireAt(1, 'Network.loadingFinished', { requestId: 'p3' });
  check('and only once', captured.length, 3);

  // Loaded already: the content is asked for at once, not after a refusal.
  captured.length = 0;
  let there = true;
  const asked = [];
  chrome.debugger.sendCommand = async (target, method) => {
    asked.push(method);
    if (method === 'Network.streamResourceContent') { there = false; throw new Error('already finished loading'); }
    if (method === 'Network.getResponseBody') {
      if (!there) throw new Error('No resource with given identifier found');
      return { body: '<p>done</p>', base64Encoded: false };
    }
    return send(target, method);
  };
  await from('https://app.example.com/reply', 'p4');
  await fireAt(1, 'Network.loadingFinished', { requestId: 'p4' });
  check('a page that had loaded already', seen(), [['/reply', '<p>done</p>']]);

  captured.length = 0;
  asked.length = 0;
  config = baseConfig({ captureResponseBodies: false });
  await from('https://app.example.com/reply', 'p5');
  await fireAt(1, 'Network.loadingFinished', { requestId: 'p5' });
  check('nothing is read when contents are switched off', [seen(), asked.filter((m) => m.startsWith('Network.'))], [[['/reply', '']], []]);
  chrome.debugger.sendCommand = send;
}

section('which tabs stay connected');
{
  const open = new Map();
  chrome.tabs = {
    query: async () => [...open].filter(([, url]) => url.startsWith('http')).map(([id, url]) => ({ id, url })),
    get: async (id) => { if (!open.has(id)) throw new Error('No tab'); return { id, url: open.get(id) }; },
  };
  const sync = async () => { await syncAttachments((h) => h === 'app.example.com', (h) => h !== 'off.example.net'); return getAttachedTabs().sort(); };
  open.set(1, 'https://app.example.com/').set(2, 'about:blank').set(4, 'https://news.example.org/');
  check('the target, and an empty tab on its way to it', await sync(), [1, 2]);
  open.set(1, 'https://login.example.org/');
  open.set(2, 'https://app.example.com/');
  check('a tab that is away to sign in', await sync(), [1, 2]);
  open.set(1, 'https://off.example.net/');
  check('not on a host that the user excluded', await sync(), [2]);
  open.set(2, 'chrome://extensions/');
  check('not on a page of Chrome', await sync(), []);
  open.set(1, 'https://app.example.com/');
  await sync();
  open.delete(1);
  check('not after it was closed', await sync(), []);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) {
  console.log('\nFailures:');
  failures.forEach((f) => console.log('  ' + f));
  process.exit(1);
}
