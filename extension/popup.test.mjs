// Tests for the popup's scope card.
//
// The host lists are click targets that update every two seconds while traffic is flowing. Rows must keep
// their position and their DOM identity across re-renders, or a button moves (or is replaced) under the
// pointer. These tests drive the real popup.js against a minimal DOM.
//
// Run with: node popup.test.mjs

import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(here, 'popup.js'), 'utf8');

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
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/* ------------------------------------------------------------------ minimal DOM */

function makeElement(tag = 'div') {
  const el = {
    tagName: tag,
    children: [],
    parent: null,
    style: {},
    dataset: {},
    attributes: {},
    className: '',
    _text: '',
    value: '',
    checked: false,
    disabled: false,
    title: '',
    type: '',
    options: [],
    selectedIndex: -1,
    listeners: {},
    classList: {
      _set: new Set(),
      add(...c) { c.forEach((x) => this._set.add(x)); },
      remove(...c) { c.forEach((x) => this._set.delete(x)); },
      toggle(c, on = !this._set.has(c)) { on ? this._set.add(c) : this._set.delete(c); },
      contains(c) { return this._set.has(c); },
    },
    appendChild(child) {
      child.parent = el;
      el.children.push(child);
      return child;
    },
    remove() {
      if (!el.parent) return;
      const i = el.parent.children.indexOf(el);
      if (i >= 0) el.parent.children.splice(i, 1);
      el.parent = null;
    },
    addEventListener(type, fn) {
      (el.listeners[type] = el.listeners[type] || []).push(fn);
    },
    setAttribute(name, value) { el.attributes[name] = value; },
    getAttribute(name) { return el.attributes[name]; },
    click() { (el.listeners.click || []).forEach((fn) => fn({ stopPropagation() {} })); },
  };

  Object.defineProperty(el, 'textContent', {
    get() { return el._text; },
    set(v) { el._text = String(v); el.children.length = 0; },
  });
  Object.defineProperty(el, 'innerHTML', {
    get() { return el._html || ''; },
    set(v) { el._html = String(v); },
  });

  return el;
}

function buildContext(sendMessageImpl, initialStorage) {
  const elements = new Map();
  const getElementById = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement('div'));
    return elements.get(id);
  };

  const documentStub = {
    addEventListener() {},
    getElementById,
    createElement: (tag) => makeElement(tag),
    createTextNode: (text) => {
      const node = makeElement('#text');
      node.textContent = String(text);
      return node;
    },
  };

  const storage = { ...(initialStorage || {}) };

  const context = {
    document: documentStub,
    console: { log() {}, warn() {}, error() {} },
    setInterval: () => 0,
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearInterval: () => {},
    clearTimeout: (id) => clearTimeout(id),
    // popup.js's fetchWithTimeout wraps every framework fetch in an AbortController + timeout.
    AbortController,
    fetch: async () => ({ ok: false, status: 0, json: async () => ({}) }),
    URL,
    JSON,
    Promise,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Set,
    Map,
    Math,
    Date,
    Error,
    chrome: {
      runtime: {
        sendMessage: sendMessageImpl,
        lastError: null,
        onMessage: { addListener() {} },
      },
      storage: {
        local: {
          // Chrome returns ONLY the requested keys. This stub used to return the whole store,
          // which hid a whole class of bug: code that forgot to ask for a key still saw it here
          // and read undefined in the browser, so a test could be green while the feature was
          // dead in production.
          get: async (keys) => {
            if (keys === null || keys === undefined) return { ...storage };
            const wanted = Array.isArray(keys) ? keys : [keys];
            const out = {};
            wanted.forEach((key) => {
              if (Object.prototype.hasOwnProperty.call(storage, key)) out[key] = storage[key];
            });
            return out;
          },
          set: async (patch) => Object.assign(storage, patch),
        },
      },
      tabs: { query: async () => [], create() {} },
    },
    elements,
    storage,
  };
  context.globalThis = context;
  context.window = context;

  vm.createContext(context);
  vm.runInContext(source, context);
  return context;
}

/* ------------------------------------------------------------------ helpers */

// Drives the popup through its real state-refresh path with the given worker state.
function withState(context, state) {
  context.__state = state;
  return context.refreshSessionState();
}

const rowsOf = (context, list = 'outOfScopeList') =>
  context.elements.get(list).children;

const hostsOf = (context, list) =>
  rowsOf(context, list).map((row) => row.children[0].textContent);

const countsOf = (context) =>
  rowsOf(context).map((row) => row.children[2].textContent);

// Row layout is [label, idp-hint, count, Sign-in only button, Allow button].
const allowButtonOf = (row) => row.children[4];
const signInButtonOf = (row) => row.children[3];

function baseState(observed) {
  return {
    active: true,
    scopeTargetId: 'target-a',
    scopeVersion: 'v1',
    scopeError: null,
    observedOutOfScope: observed,
    deepCapture: { enabled: false, attachedTabs: [], errors: [] },
    stats: { requestCount: 1, endpointCount: 1, queuedCount: 0, failedCount: 0, withResponseBody: 0 },
  };
}

/* ------------------------------------------------------------------ tests */

section('out-of-scope rows keep their order as counts change');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });

  await withState(context, baseState({ 'api.example.com': 1, 'cdn.example.com': 1, 'analytics.io': 1 }));
  check('initial order is first-seen order', hostsOf(context), ['api.example.com', 'cdn.example.com', 'analytics.io']);

  const firstRow = rowsOf(context)[0];
  const firstButton = allowButtonOf(firstRow);

  // Counts diverge hard: analytics is now by far the busiest.
  await withState(context, baseState({ 'api.example.com': 3, 'cdn.example.com': 47, 'analytics.io': 512 }));
  check('order is unchanged after counts diverge', hostsOf(context), ['api.example.com', 'cdn.example.com', 'analytics.io']);
  check('counts updated in place', countsOf(context), ['3', '47', '512']);

  // Identity, not just position: a recreated node is a button that vanishes mid-click.
  check('row DOM node is reused', rowsOf(context)[0] === firstRow, true);
  check('Allow button DOM node is reused', allowButtonOf(rowsOf(context)[0]) === firstButton, true);
}

section('a newly seen host appends without disturbing existing rows');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });

  await withState(context, baseState({ 'api.example.com': 1, 'cdn.example.com': 1 }));
  const [rowA, rowB] = rowsOf(context);

  await withState(context, baseState({ 'api.example.com': 2, 'cdn.example.com': 2, 'late.example.net': 1 }));
  check('appended at the end', hostsOf(context), ['api.example.com', 'cdn.example.com', 'late.example.net']);
  check('first row untouched', rowsOf(context)[0] === rowA, true);
  check('second row untouched', rowsOf(context)[1] === rowB, true);
}

section('every other row is tinted so a domain reads across to its button');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });

  await withState(context, baseState({ a: 1, b: 1, c: 1, d: 1 }));
  const shades = rowsOf(context).map((r) => r.style.backgroundColor);
  check('alternating tint', shades, [
    'transparent',
    'rgba(220, 53, 69, 0.14)',
    'transparent',
    'rgba(220, 53, 69, 0.14)',
  ]);
}

section('the count sits in its own cell so the button never shifts');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });

  await withState(context, baseState({ 'api.example.com': 1 }));
  const row = rowsOf(context)[0];
  check('host label holds only the host', row.children[0].textContent, 'api.example.com');
  check('count is a separate fixed-width cell', row.children[2].style.width, '38px');
  check('button is fixed width', allowButtonOf(row).style.width, '46px');

  await withState(context, baseState({ 'api.example.com': 999999 }));
  check('a much larger count does not touch the label', row.children[0].textContent, 'api.example.com');
  check('button width is still fixed', allowButtonOf(row).style.width, '46px');
}

// The worker takes a decided host off the observed list and answers with the new scope.
const viewOf = (more) => ({
  version: 'v1', line: 'In scope: app.example.com', recorded: '', inScope: [], signIn: [], waiting: [], problem: '', ...more,
});
function decidingWorker(sent, answer) {
  return async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: worker.context.__state };
    if (msg.action !== 'decideHost') return { success: true };
    sent.push([msg.scopeTargetId, msg.host, msg.decision]);
    const next = { ...worker.context.__state.observedOutOfScope };
    delete next[msg.host];
    worker.context.__state = { ...worker.context.__state, observedOutOfScope: next };
    return answer || { success: true, note: '', scope: viewOf() };
  };
}
const worker = { context: null };

section('allowing a host removes only its own row');
{
  const sent = [];
  const context = buildContext(decidingWorker(sent));
  worker.context = context;

  await withState(context, baseState({ 'api.example.com': 1, 'cdn.example.com': 1, 'analytics.io': 1 }));
  const [, , rowC] = rowsOf(context);

  allowButtonOf(rowsOf(context)[1]).click();
  check('both buttons wait for the answer', [allowButtonOf(rowsOf(context)[1]).textContent, signInButtonOf(rowsOf(context)[1]).disabled], ['…', true]);
  await tick();
  await tick();

  check('the decision goes to the framework', sent, [['target-a', 'cdn.example.com', 'allow']]);
  check('only the allowed host left the list', hostsOf(context), ['api.example.com', 'analytics.io']);
  check('the untouched row kept its DOM node', rowsOf(context)[1] === rowC, true);
  check('tint recalculated for the new positions', rowsOf(context)[1].style.backgroundColor, 'rgba(220, 53, 69, 0.14)');
}

section('the Sign-in only button records a host without opening it for tools');
{
  const sent = [];
  const context = buildContext(decidingWorker(sent));
  worker.context = context;

  await withState(context, baseState({
    'cognito-idp.us-east-1.amazonaws.com': 4,
    'analytics.io': 2,
  }));

  // The IdP pattern hint appears on the Cognito host and not on the plain third-party host.
  check('a known IdP host is hinted', rowsOf(context)[0].children[1].textContent, 'IdP?');
  check('a non-IdP host is not hinted', rowsOf(context)[1].children[1].textContent, '');

  signInButtonOf(rowsOf(context)[0]).click();
  await tick();
  await tick();

  check('the decision goes to the framework', sent, [['target-a', 'cognito-idp.us-east-1.amazonaws.com', 'signIn']]);
  check('the host left the list', hostsOf(context), ['analytics.io']);
}

section('a refused decision brings the buttons back and says why');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: false, error: 'You may not change this target.' };
  });
  await withState(context, baseState({ 'api.example.com': 1 }));
  allowButtonOf(rowsOf(context)[0]).click();
  await tick();
  await tick();
  check('the row is still there', hostsOf(context), ['api.example.com']);
  check('its buttons work again', [allowButtonOf(rowsOf(context)[0]).textContent, allowButtonOf(rowsOf(context)[0]).disabled], ['Allow', false]);
  check('the reason shows', context.elements.get('scopeNote').textContent, 'You may not change this target.');
}

section('the list is hidden when there is nothing out of scope');
{
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });

  await withState(context, baseState({ 'api.example.com': 1 }));
  check('block visible with entries', context.elements.get('outOfScopeBlock').classList.contains('d-none'), false);

  await withState(context, baseState({}));
  check('block hidden when empty', context.elements.get('outOfScopeBlock').classList.contains('d-none'), true);
  check('rows cleared', rowsOf(context).length, 0);
}

/* ------------------------------------------------------ the scope the framework answers */

const text = (context, id) => (context.elements.get(id) || { textContent: '' }).textContent;
const hidden = (context, id) => context.elements.get(id).classList.contains('d-none');
const chipsOf = (context, list) => context.elements.get(list).children;

section('the card shows what the framework says about the chosen target');
{
  const sent = [];
  const scopes = {
    'target-a': viewOf({
      line: 'In scope: app.example.com and 2 more hosts',
      recorded: 'All of example.com is recorded, but tools only use the hosts in scope.',
      inScope: [{ host: 'opened.example.com', undo: false }, { host: 'api.example.net', undo: true }],
      signIn: [{ host: 'login.example.org', undo: true }],
      waiting: [{ host: 'b.example.com', count: 34 }, { host: 'c.example.com', count: 2 }],
    }),
    'target-b': viewOf({ line: 'In scope: localhost' }),
  };
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: { active: false } };
    if (msg.action === 'getTargetScope') return { success: true, scope: scopes[msg.scopeTargetId] };
    if (msg.action === 'decideHost') {
      sent.push([msg.host, msg.decision]);
      return { success: true, note: 'x stays in scope.', scope: scopes[msg.scopeTargetId] };
    }
    return { success: true };
  });
  const select = context.document.getElementById('targetSelect');

  await context.loadTargetScope();
  context.renderScope();
  check('no target', text(context, 'scopeLine'), 'Select a target to see its scope.');

  select.value = 'target-a';
  const reading = context.loadTargetScope();
  check('while it is read', [text(context, 'scopeLine'), context.elements.get('addHostBtn').disabled], ['Reading the scope...', true]);
  await reading;
  check('one line says what is in scope', text(context, 'scopeLine'), 'In scope: app.example.com and 2 more hosts');
  check('and that more is recorded', hidden(context, 'scopeRecorded'), false);
  check('the hosts beside the target, and which can be undone', chipsOf(context, 'scopeHostList').map((c) => [c.children[0].textContent, c.children.length]),
    [['opened.example.com', 1], ['api.example.net', 2]]);
  check('the hosts for signing in', chipsOf(context, 'authHostList').length, 1);
  check('the hosts that wait', [hidden(context, 'waitingBlock'), hostsOf(context, 'waitingList')], [false, ['b.example.com', 'c.example.com']]);
  check('no recording, so nothing was left out of one', hidden(context, 'outOfScopeBlock'), true);

  // The framework sorts by traffic. The rows on screen stay where they are.
  const first = rowsOf(context, 'waitingList')[0];
  scopes['target-a'] = { ...scopes['target-a'], waiting: [{ host: 'new.example.com', count: 90 }, { host: 'c.example.com', count: 60 }, { host: 'b.example.com', count: 35 }] };
  await context.loadTargetScope();
  check('rows stay in place', hostsOf(context, 'waitingList'), ['b.example.com', 'c.example.com', 'new.example.com']);
  check('and are the same nodes', rowsOf(context, 'waitingList')[0] === first, true);

  chipsOf(context, 'scopeHostList')[1].children[1].click();
  await tick();
  await tick();
  check('a decision can be undone', sent, [['api.example.net', 'undo']]);
  check('what it did not change is said', text(context, 'scopeNote'), 'x stays in scope.');

  const input = context.document.getElementById('addHostInput');
  input.value = ' https://typed.example.net/a ';
  await context.decideTypedHost('signIn');
  check('a typed host goes to the framework as typed', [sent[1], input.value], [['https://typed.example.net/a', 'signIn'], '']);

  select.value = 'target-b';
  await context.loadTargetScope();
  check('another target has its own hosts', [text(context, 'scopeLine'), chipsOf(context, 'scopeHostList').length, hostsOf(context, 'waitingList')],
    ['In scope: localhost', 0, []]);
  check('and no note from the last one', text(context, 'scopeNote'), '');
}

section('an answer for the target chosen before is dropped');
{
  const answers = {};
  const context = buildContext((msg) => (msg.action === 'getTargetScope'
    ? new Promise((resolve) => { answers[msg.scopeTargetId] = resolve; })
    : Promise.resolve({ success: true })));
  const select = context.document.getElementById('targetSelect');
  select.value = 'target-a';
  const a = context.loadTargetScope();
  select.value = 'target-b';
  const b = context.loadTargetScope();
  answers['target-b']({ success: true, scope: viewOf({ line: 'B' }) });
  answers['target-a']({ success: true, scope: viewOf({ line: 'A' }) });
  await Promise.all([a, b]);
  check('the later choice wins', text(context, 'scopeLine'), 'B');
}

section('a scope that cannot be read is said, not guessed');
{
  let recording = false;
  const context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState') return { success: true, state: { ...baseState({}), active: recording, scopeError: recording ? 'Lost it. Until then the last known scope is used.' : null } };
    if (msg.action === 'getTargetScope') return { success: false, error: 'Update the framework.' };
    return { success: true };
  });
  context.document.getElementById('targetSelect').value = 'target-a';
  await context.loadTargetScope();
  check('the line', text(context, 'scopeLine'), 'The scope of this target is not known, so a recording cannot start.');
  check('the reason', [text(context, 'scopeProblem'), hidden(context, 'scopeProblem')], ['Update the framework.', false]);
  check('nothing can be decided', context.elements.get('addHostBtn').disabled, true);

  recording = true;
  await context.refreshSessionState();
  check('a running recording says what it goes by', text(context, 'scopeProblem'), 'Lost it. Until then the last known scope is used.');
}

section('the settings hold nothing about the scope');
{
  const sent = [];
  const context = buildContext(
    async (msg) => {
      sent.push(msg);
      if (msg.action === 'getSessionState') return { success: true, state: context.__state };
      return { success: true };
    },
    { includeSubdomains: true },
  );

  await context.loadSettings();
  await withState(context, baseState({}));
  await context.saveSettings();

  const update = sent.find((m) => m.action === 'updateSettings');
  check('only how to record', Object.keys(update.settings), ['captureStatic', 'captureResponseBodies', 'captureMediaBodies', 'deepCapture']);
}

section('the deep capture switch goes straight to the worker');
{
  const sent = [];
  const context = buildContext(async (msg) => {
    sent.push(msg);
    if (msg.action === 'getSessionState') return { success: true, state: context.__state };
    return { success: true };
  });
  await withState(context, baseState({}));
  for (const wanted of [true, false]) {
    context.document.getElementById('deepCapture').checked = wanted;
    await context.toggleDeepCapture();
  }
  check('on, then off', sent.filter((m) => m.action === 'setDeepCapture').map((m) => m.enabled), [true, false]);
}

/* ------------------------------------------------ pasting a block of scope rules */

// One line, one rule, or a whole pasted block all take the same add path. The splitter is where the
// delimiters live, and the one trap is a regex rule whose {m,n} quantifier contains a comma.

section('a pasted block splits on newlines and commas');
{
  const context = buildContext(async () => ({ success: true }));
  const split = context.splitScopeRuleBlock;

  check('one rule per line', split('=console.tailspin.example\napi.tailspin-cloud.example\n!dev.api.tailspin-cloud.example'),
    ['=console.tailspin.example', 'api.tailspin-cloud.example', '!dev.api.tailspin-cloud.example']);
  check('comma separated on one line', split('a.example.com, b.example.com,c.example.com'),
    ['a.example.com', 'b.example.com', 'c.example.com']);
  check('newlines and commas mixed', split('a.example.com, b.example.com\nc.example.com'),
    ['a.example.com', 'b.example.com', 'c.example.com']);
  check('blanks and stray separators are dropped',
    split('  \n a.example.com \n\n , ,  \n b.example.com \n'),
    ['a.example.com', 'b.example.com']);
  check('CRLF is handled', split('a.example.com\r\nb.example.com'),
    ['a.example.com', 'b.example.com']);
  check('exact duplicates collapse, first-seen order kept',
    split('a.example.com\nB.EXAMPLE.com\na.example.com'),
    ['a.example.com', 'B.EXAMPLE.com']);
  check('empty input is no rules', split(''), []);
  check('null input is no rules', split(null), []);
}

section('a regex rule keeps its commas; only non-regex lines comma-split');
{
  const context = buildContext(async () => ({ success: true }));
  const split = context.splitScopeRuleBlock;

  check('a re: line with {m,n} is one rule', split('re:prod-[0-9]{1,3}\\.acme\\.io'),
    ['re:prod-[0-9]{1,3}\\.acme\\.io']);
  check('a denied regex is one rule too', split('!re:prod-[0-9]{2,4}\\.acme\\.io'),
    ['!re:prod-[0-9]{2,4}\\.acme\\.io']);
  check('a regex line among host lines stays intact',
    split('example.com\nre:web-[0-9]{1,2}\\.acme\\.io\napi.example.com'),
    ['example.com', 're:web-[0-9]{1,2}\\.acme\\.io', 'api.example.com']);
  check('a plain line still comma-splits next to a regex line',
    split('a.example.com, b.example.com\nre:x-[0-9]{1,4}\\.io'),
    ['a.example.com', 'b.example.com', 're:x-[0-9]{1,4}\\.io']);
}

section('adding a pasted block posts each rule and clears the box');
{
  const posted = [];
  const worker = [];
  const context = buildContext(async (msg) => {
    worker.push(msg.action);
    if (msg.action === 'getSessionState') return { success: true, state: { active: false } };
    return { success: true };
  });
  context.fetch = async (url, options) => {
    const method = (options && options.method) || 'GET';
    if (method === 'POST' && /\/api\/scope-rules$/.test(url)) {
      posted.push(JSON.parse(options.body).typed);
      return { ok: true, status: 201, text: async () => '', json: async () => ({}) };
    }
    if (/\/api\/scope-rules\//.test(url)) {
      return { ok: true, status: 200, json: async () => ({ rules: [], rules_active: false }) };
    }
    return { ok: false, status: 404, text: async () => 'no', json: async () => ({}) };
  };

  context.document.getElementById('targetSelect').value = 'target-x';
  const input = context.document.getElementById('scopeRuleInput');
  input.value = '=console.tailspin.example\napi.tailspin-cloud.example, !dev.api.tailspin-cloud.example';

  await context.addScopeRule();

  check('each rule was posted once', posted,
    ['=console.tailspin.example', 'api.tailspin-cloud.example', '!dev.api.tailspin-cloud.example']);
  check('the box is cleared when all applied', input.value, '');
  check('the worker reads the scope again', worker.includes('getTargetScope'), true);
  check('the summary counts the additions', context.elements.get('scopeRulePreview').textContent, '3 added');
}

section('a bad line in a block is kept for fixing while the good ones apply');
{
  const posted = [];
  const context = buildContext(async () => ({ success: true }));
  context.fetch = async (url, options) => {
    const method = (options && options.method) || 'GET';
    if (method === 'POST' && /\/api\/scope-rules$/.test(url)) {
      const typed = JSON.parse(options.body).typed;
      posted.push(typed);
      if (typed === 'not a host!!') {
        return { ok: false, status: 400, text: async () => '"not a host!!" is not a valid host', json: async () => ({}) };
      }
      return { ok: true, status: 201, text: async () => '', json: async () => ({}) };
    }
    if (/\/api\/scope-rules\//.test(url)) {
      return { ok: true, status: 200, json: async () => ({ rules: [], rules_active: false }) };
    }
    return { ok: false, status: 404, text: async () => 'no', json: async () => ({}) };
  };

  context.document.getElementById('targetSelect').value = 'target-x';
  const input = context.document.getElementById('scopeRuleInput');
  input.value = 'good.example.com\nnot a host!!\napi.example.com';

  await context.addScopeRule();

  check('all three were attempted', posted.length, 3);
  check('only the bad line is kept in the box', input.value, 'not a host!!');
  const preview = context.elements.get('scopeRulePreview');
  check('summary counts both outcomes', preview.textContent, '2 added  ·  1 not added');
  check('the failing rule and its reason are shown', preview.children[0].textContent,
    'not a host!!: "not a host!!" is not a valid host');
}

section('a rule that needs a confirmation is confirmed once, then stored');
{
  const posted = [];
  let confirmShown = '';
  const context = buildContext(async () => ({ success: true }));
  context.confirm = (message) => { confirmShown = message; return true; };
  context.fetch = async (url, options) => {
    const method = (options && options.method) || 'GET';
    if (method === 'POST' && /\/api\/scope-rules$/.test(url)) {
      const body = JSON.parse(options.body);
      posted.push({ typed: body.typed, confirm_wide: body.confirm_wide });
      // The wide rule is refused until its canonical text comes back as confirm_wide.
      if (body.typed === '~jivo' && body.confirm_wide !== '~jivo') {
        return {
          ok: false,
          status: 428,
          text: async () => '"~jivo" can admit hosts nobody has seen yet. It has not been saved. To save it anyway, confirm by sending confirm_wide exactly as "~jivo", or bound it.',
          json: async () => ({}),
        };
      }
      return { ok: true, status: 201, text: async () => '', json: async () => ({}) };
    }
    if (/\/api\/scope-rules\//.test(url)) {
      return { ok: true, status: 200, json: async () => ({ rules: [], rules_active: false }) };
    }
    return { ok: false, status: 404, text: async () => 'no', json: async () => ({}) };
  };

  context.document.getElementById('targetSelect').value = 'target-x';
  const input = context.document.getElementById('scopeRuleInput');
  input.value = 'example.com\n~jivo';

  await context.addScopeRule();

  check('the wide rule was first tried without confirmation', posted[1], { typed: '~jivo', confirm_wide: '' });
  check('then re-sent with its canonical text', posted[2], { typed: '~jivo', confirm_wide: '~jivo' });
  check('the operator was prompted once', confirmShown.includes('~jivo'), true);
  check('everything applied, so the box is cleared', input.value, '');
  check('summary counts all as added', context.elements.get('scopeRulePreview').textContent, '2 added');
}

section('a scope rule that was not removed says so');

{
  const context = buildContext(async () => ({ ok: true }));
  let answer = { ok: false, status: 403, json: async () => ({ message: 'You do not have permission to access this scope target' }) };
  context.fetch = async (url, init = {}) => {
    if (init.method === 'DELETE') {
      if (answer instanceof Error) throw answer;
      return answer;
    }
    return { ok: true, status: 200, json: async () => ({ rules: [], rules_active: false }) };
  };
  const shown = () => context.elements.get('scopeRulePreview')?.textContent || '';

  await context.removeScopeRule('rule-1');
  check('the popup shows why the framework refused', shown(), 'You do not have permission to access this scope target');

  answer = { ok: false, status: 502, json: async () => { throw new Error('not JSON'); } };
  await context.removeScopeRule('rule-1');
  check('a refusal without a reason still shows', shown(), 'The framework did not remove this rule (HTTP 502).');

  answer = new Error('offline');
  await context.removeScopeRule('rule-1');
  check('an unreachable framework shows', shown().startsWith('Could not reach the framework'), true);

  context.document.getElementById('scopeRulePreview').textContent = '';
  answer = { ok: true, status: 200, json: async () => ({}) };
  await context.removeScopeRule('rule-1');
  check('a removed rule shows no problem', shown(), '');
}

/* ------------------------------------------------------------------ the target and the tab */

// One server that was found by address and has a name, one that has only an address, and a name of its own.
const PORTAL = { id: 'portal', type: 'URL', scope_target: 'https://portal.northwind.example', other_hosts: ['203.0.113.123'], sign_in_host: 'login.northwind.example' };
const BARE = { id: 'bare', type: 'URL', scope_target: 'https://203.0.113.27', sign_in_host: 'login.northwind.example' };
const SHOP = { id: 'shop', type: 'URL', scope_target: 'https://shop.northwind.example' };
const ADMIN = { id: 'admin', type: 'URL', scope_target: 'https://shop.northwind.example:8443' };
const quiet = async () => ({ success: true });
const tabAt = (host, trail = [], port = '') => ({ host, port, trail, signsIn: false });

section('the target of a tab is found by name, by address and by where it signs in');
{
  const { chooseTarget } = buildContext(quiet);
  const pick = (targets, tab, last) => (chooseTarget(targets, tab, last) || { id: '' }).id;
  const all = [SHOP, ADMIN, BARE, PORTAL];
  check('by its name', pick(all, tabAt('portal.northwind.example')), 'portal');
  check('by its IP address', pick(all, tabAt('203.0.113.123')), 'portal');
  check('with www', pick(all, tabAt('www.shop.northwind.example')), 'shop');
  check('by its port', pick(all, tabAt('shop.northwind.example', [], '8443')), 'admin');
  check('where the tab came from', pick(all, tabAt('login.northwind.example', ['203.0.113.123', 'login.northwind.example'])), 'portal');
  check('two sign in there: the one that is open in the framework',
    pick([SHOP, BARE, { ...PORTAL, active: true }], tabAt('login.northwind.example')), 'portal');
  check('two sign in there: the last one that was used', pick(all, tabAt('login.northwind.example'), 'portal'), 'portal');
  check('any other page: the one that is open in the framework', pick([SHOP, { ...BARE, active: true }], tabAt('news.example.org')), 'bare');
  check('no page and nothing open', pick(all, tabAt('')), '');
  check('no targets', pick([], tabAt('news.example.org')), '');
  const onFramework = { ...tabAt('localhost'), framework: true, frameworkTarget: 'shop' };
  check('on the framework: the target of the open page', pick([SHOP, { ...BARE, active: true }], onFramework, 'portal'), 'shop');
  check('on another page of the framework', pick([SHOP, { ...BARE, active: true }], { ...onFramework, frameworkTarget: '' }), 'bare');
}

section('Start connects the extension by itself');
{
  let pairing = { success: false, error: 'Sign in to Ars0n Framework first, then try again.' };
  const sent = [];
  let context;
  context = buildContext(async (msg) => {
    sent.push(msg.action);
    if (msg.action === 'getSessionState' && context.__state) return { success: true, state: context.__state };
    if (msg.action === 'pairFromPage') {
      if (pairing.success) context.storage.extensionAuthToken = 'token-1';
      return pairing;
    }
    if (msg.action === 'startCapture') return { success: true, sessionId: 's1' };
    return { success: true };
  });
  context.chrome.tabs.query = async () => [{ id: 4, url: 'http://localhost/#/url/starting-point?t=shop' }];
  context.fetch = async (url) => ({ ok: true, status: 200, json: async () => (url.endsWith('/scopetarget/read') ? [SHOP, { ...PORTAL, active: true }] : {}) });
  const el = (id) => context.document.getElementById(id);
  context.initializeEventListeners();
  await context.loadSettings();
  await context.checkFrameworkConnection();
  check('the target of the framework page is chosen', [el('targetSelect').value, el('tabLine').textContent], ['shop', 'Press Start, then Open target on the framework page.']);

  const select = el('targetSelect');
  select.options = select.children;
  select.selectedIndex = select.children.findIndex((o) => o.value === 'shop');

  sent.length = 0;
  await context.startCapture();
  check('not signed in: nothing starts, and it says why', [sent.includes('startCapture'), el('errorMessage').textContent], [false, 'Sign in to Ars0n Framework first, then try again.']);
  pairing = { success: true, user: { displayName: 'A' } };
  sent.length = 0;
  await context.startCapture();
  check('signed in: it connects, then starts', sent.filter((a) => /pair|startCapture/.test(a)), ['pairFromPage', 'startCapture']);
  sent.length = 0;
  await context.startCapture();
  check('connected: no second time', sent.includes('pairFromPage'), false);
  await withState(context, { ...baseState({}), scopeTargetId: 'shop' });
  check('while it records, the next step', el('tabLine').textContent, 'Now press Open target on the framework page.');
}

section('the popup says where the tab is');
{
  const { describeTab } = buildContext(quiet);
  const view = { signIn: [{ host: 'login.northwind.example' }], inScope: [{ host: 'api.northwind.example' }] };
  const line = (target, tab) => describeTab(target, tab, view).line;
  check('opened by address', line(PORTAL, tabAt('203.0.113.123')), 'This tab is your target, opened by its IP address.');
  check('opened by name', line(PORTAL, tabAt('portal.northwind.example')), 'This tab is your target, opened by its name.');
  check('a target with one address', line(SHOP, tabAt('shop.northwind.example')), 'This tab is your target.');
  check('a host that is tested too', line(PORTAL, tabAt('api.northwind.example')), 'Another host that you test too.');
  check('another page', line(PORTAL, tabAt('news.example.org')), 'This tab is not your target.');
  check('a page that is no web page', line(PORTAL, tabAt('')), 'Open your target in this tab.');
  check('no target', describeTab(null, tabAt('news.example.org'), null).line, '');

  const signIn = describeTab(PORTAL, tabAt('login.northwind.example', ['203.0.113.123', 'login.northwind.example']), view);
  check('on the way to sign in', signIn, {
    line: 'Another host, but your target sent you here to sign in.',
    trail: [{ host: '203.0.113.123', note: 'Your target, by IP', here: false }, { host: 'login.northwind.example', note: 'Sign-in only', here: true }],
    ask: 'login.northwind.example',
    choice: 'signIn',
    decided: true,
  });
  const live = { ...tabAt('sso.partner.example', ['203.0.113.123', 'sso.partner.example']), signsIn: true };
  const about = describeTab(PORTAL, live, view);
  check('a sign-in host nobody knew before', [about.line, about.trail[1].note, about.choice, about.decided],
    ['Another host, but your target sent you here to sign in.', 'Sign-in only', 'signIn', false]);
  check('a page to sign in on that the target did not lead to', describeTab(PORTAL, { ...live, trail: [] }, view).line, 'This tab is not your target.');
  const link = describeTab(PORTAL, tabAt('docs.partner.example', ['203.0.113.123', 'docs.partner.example']), view);
  check('any other host the target leads to', [link.line, link.ask, link.choice], ['Another host. You came here from your target.', 'docs.partner.example', '']);
  check('the same without a noted way', describeTab(PORTAL, tabAt('login.northwind.example'), view).trail.map((s) => s.host),
    ['portal.northwind.example', 'login.northwind.example']);
  const back = describeTab(PORTAL, tabAt('portal.northwind.example', ['203.0.113.123', 'login.northwind.example', 'portal.northwind.example']), view);
  check('back again', [back.line, back.trail.map((s) => s.note), back.ask],
    ['Back on your target, opened by its name.', ['Your target, by IP', 'Sign-in only', 'Your target, by name'], '']);
}

section('the target block and the choice about the sign-in host');
{
  const sent = [];
  let context;
  context = buildContext(async (msg) => {
    if (msg.action === 'getSessionState' && context.__state) return { success: true, state: context.__state };
    if (msg.action === 'getTabTrail') return { success: true, trail: ['203.0.113.123', 'login.northwind.example'] };
    if (msg.action === 'getTargetScope') return { success: true, scope: viewOf({ signIn: [{ host: 'login.northwind.example', undo: true }] }) };
    if (msg.action === 'decideHost') {
      sent.push([msg.scopeTargetId, msg.host, msg.decision]);
      return { success: true, note: '', scope: viewOf({ inScope: [{ host: 'login.northwind.example', undo: true }] }) };
    }
    return { success: true };
  });
  context.chrome.tabs.query = async () => [{ id: 4, url: 'https://login.northwind.example/idp/SSO' }];
  context.fetch = async (url) => ({ ok: true, status: 200, json: async () => (url.endsWith('/scopetarget/read') ? [SHOP, PORTAL] : {}) });
  const el = (id) => context.document.getElementById(id);
  const hidden = (id) => el(id).classList.contains('d-none');
  context.initializeEventListeners();
  await context.checkFrameworkConnection();
  await context.loadScope();

  check('the target is preselected', el('targetSelect').value, 'portal');
  check('its name and its address are shown', [el('targetName').textContent, el('targetAddress').textContent], ['portal.northwind.example', '203.0.113.123']);
  check('the list of targets is closed', [hidden('targetPicker'), hidden('switchTargetBtn')], [true, false]);
  check('its hosts are noted for the worker', context.storage.targetHosts,
    ['shop.northwind.example', 'portal.northwind.example', '203.0.113.123', 'login.northwind.example']);
  check('the way of the tab', el('tabTrail').children.map((li) => li.children.map((c) => c.textContent)),
    [['203.0.113.123', 'Your target, by IP'], ['login.northwind.example', 'Sign-in only. You are here.']]);
  check('sign-in only is chosen', [hidden('hostChoice'), el('hostChoiceSignIn').checked, el('hostChoiceAllow').checked], [false, true, false]);

  el('hostChoiceAllow').value = 'allow';
  el('hostChoiceAllow').listeners.change.forEach((fn) => fn());
  await tick();
  await tick();
  check('the other choice goes to the framework', sent, [['portal', 'login.northwind.example', 'allow']]);
  check('and holds', [el('hostChoiceSignIn').checked, el('hostChoiceAllow').checked, el('hostChoiceAllow').disabled], [false, true, false]);

  el('switchTargetBtn').click();
  check('Switch target opens the list', hidden('targetPicker'), false);
  await withState(context, { ...baseState({}), scopeTargetId: 'portal' });
  check('while recording the target stays', [hidden('targetPicker'), hidden('switchTargetBtn'), el('recordNote').textContent],
    [true, true, 'Recording the pages of your target. Go click around.']);
}

/* ------------------------------------------------------------------ */

console.log(`\n${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log('\nFailures:');
  failures.forEach((f) => console.log('  ' + f));
}
process.exit(fail ? 1 : 0);
