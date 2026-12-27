/* eslint-disable testing-library/no-unnecessary-act */
import { createRoot } from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import RecordAuthFlowsModal, { recordingJoined } from './RecordAuthFlowsModal';

// The window used to say "the extension is capturing" the moment Start was pressed. The extension
// joined up to 30 seconds later, so a login done right away was not recorded.

global.IS_REACT_ACT_ENVIRONMENT = true;

const TARGET_ID = '0a11ce00-e8ca-41ac-9da3-000000000001';
let container;
let root;
let recording;
let sent;

const settle = () => act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve(); });
const onPage = () => document.body.textContent;

function openRecording(ageMs) {
  const startedAt = new Date(Date.now() - ageMs).toISOString();
  return { id: 'rec-1', name: 'login recording', category: 'login', request_count: 0, started_at: startedAt, last_seen_at: startedAt };
}

async function openModal(answers = {}) {
  global.fetch = vi.fn((url) => Promise.resolve({
    ok: true,
    json: () => Promise.resolve(answers[url] || (String(url).includes('/auth-recording/active/') ? { recording } : [])),
  }));
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  act(() => {
    root.render(<RecordAuthFlowsModal show handleClose={() => {}} scopeTargetId={TARGET_ID} scopeTargetUrl="https://app.example.test" />);
  });
  await settle();
}

async function answer(data) {
  await act(async () => {
    window.dispatchEvent(new MessageEvent('message', { data: { __ars0n: '__ars0n_framework__', action: 'joinAuthRecordingResult', ...data }, source: window }));
  });
  await settle();
}

beforeEach(() => {
  sent = vi.spyOn(window, 'postMessage').mockImplementation(() => {});
});

afterEach(() => {
  if (root) act(() => { root.unmount(); });
  if (container) container.remove();
  root = undefined;
  container = undefined;
  vi.restoreAllMocks();
});

test('it asks the extension to join and waits for it before it says to sign in', async () => {
  recording = openRecording(1000);
  await openModal();
  expect(sent).toHaveBeenCalledWith(
    { __ars0n: '__ars0n_framework__', action: 'joinAuthRecording', scopeTargetId: TARGET_ID }, window.location.origin,
  );
  expect(onPage()).toContain('Waiting for the extension');
  expect(onPage()).not.toContain('is capturing');

  recording = { ...recording, last_seen_at: new Date().toISOString() };
  await answer({ joined: true });
  expect(onPage()).toContain('The extension is capturing');
  expect(onPage()).not.toContain('Waiting for the extension');
});

test('it says why the extension cannot join', async () => {
  recording = openRecording(1000);
  await openModal();
  await answer({ joined: false, error: 'The extension is not paired.' });
  expect(onPage()).toContain('The extension is not paired.');
});

test('it says what to check when no extension answers', async () => {
  recording = openRecording(20000);
  await openModal();
  expect(onPage()).toContain('has not joined yet');
});

test('a recording that holds requests has been joined', () => {
  expect(recordingJoined({ ...openRecording(1000), request_count: 2 })).toBe(true);
  expect(recordingJoined(openRecording(1000))).toBe(false);
  expect(recordingJoined(null)).toBe(false);
});

const button = (name) => [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === name);
const press = async (element) => {
  await act(async () => { element.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
  await settle();
};

const step = (order, extra) => ({ id: `s${order}`, step_order: order, raw_request: `POST /step${order} HTTP/1.1\r\nHost: app.example.test\r\n\r\n`, response_status: 200, ...extra });
const issued = (value) => ({ name: 'sid', role: 'credential', host: 'app.example.test', value, expires_at: null, header: `Set-Cookie: sid=${value}; Path=/` });

async function replay(answer) {
  recording = null;
  await openModal({
    [`/api/auth-flows/${TARGET_ID}`]: [{ id: 'flow-1', name: 'Alice', category: 'login', step_count: 2 }],
    '/api/auth-flows/flow/flow-1/steps': [step(1), step(2)],
    '/api/auth-flows/flow/flow-1/replay': answer,
    [`/api/session-tokens/target/${TARGET_ID}/parse`]: { tokens: [{ id: 't1', name: 'Alice (sid)' }], detail: '' },
    '/api/session-tokens/t1/validate': { status: 'active', detail: 'The target accepts it.' },
  });
  await press([...document.body.querySelectorAll('strong')].find((e) => e.textContent === 'Alice'));
  await press(button('Replay'));
}

test('a replay shows each step and the session it produced, and saves that session', async () => {
  await replay([
    step(1, { issued: [issued('visitor')], captured: [{ name: 'csrf', matched: true, value: 'x' }] }),
    step(2, { response_status: 302, response_time_ms: 41.6, response_headers: { Location: ['/me'] }, issued: [issued('signed-in')], substituted: ['csrf'] }),
  ]);
  for (const text of ['This login produced sid.', 'on app.example.test', 'Kept csrf for later steps', 'Filled in csrf', 'Redirects to /me', '42 ms', 'was 200', 'Gave out sid']) {
    expect(onPage()).toContain(text);
  }
  await press(button('Save as session'));
  const [, request] = global.fetch.mock.calls.find(([url]) => url.endsWith('/parse'));
  expect(JSON.parse(request.body)).toEqual({
    raw: 'Set-Cookie: sid=signed-in; Path=/', host: 'app.example.test', auth_flow_id: 'flow-1', name: 'Alice (sid)',
  });
  expect(onPage()).toContain('Saved as "Alice (sid)". The target accepts it.');
});

test('a replay that did not sign in says so and offers nothing to save', async () => {
  await replay([step(1, { issued: [issued('visitor')] }), step(2, { response_status: 401, login_problem: 'Step 2 (POST /step2) answered 401.' })]);
  expect(onPage()).toContain('The login did not work');
  expect(onPage()).toContain('Step 2 (POST /step2) answered 401.');
  expect(button('Save as session')).toBeUndefined();
});

test('a replay without a cookie or token says that there is no session', async () => {
  await replay([step(1), step(2)]);
  expect(onPage()).toContain('This login produced no session');
  expect(onPage()).toContain('record the login again');
});

test('a replay that could not reach the target does not blame the recording', async () => {
  await replay([step(1), step(2, { error: 'connection refused' })]);
  expect(onPage()).toContain('Something went wrong at step 2.');
  expect(onPage()).toContain('connection refused');
  expect(onPage()).toContain('No session came out of this replay.');
  expect(onPage()).not.toContain('record the login again');
});
