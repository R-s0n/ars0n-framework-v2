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

async function openModal() {
  global.fetch = vi.fn((url) => Promise.resolve({
    ok: true,
    json: () => Promise.resolve(String(url).includes('/auth-recording/active/') ? { recording } : []),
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
