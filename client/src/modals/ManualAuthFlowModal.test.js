/* eslint-disable testing-library/no-unnecessary-act */
import { createRoot } from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import ManualAuthFlowModal from './ManualAuthFlowModal';

global.IS_REACT_ACT_ENVIRONMENT = true;

const TARGET_ID = '0a11ce00-e8ca-41ac-9da3-000000000001';
const FLOW = { id: 'flow-1', name: 'Login with a code', category: 'login', step_count: 1 };
const STEP = {
  id: 's1',
  step_order: 1,
  name: '',
  raw_request: 'POST /mfa HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 10\r\n\r\notp=123456',
  suggested_interaction: { kind: 'input', var_name: 'mfa_code', input_kind: 'otp' },
};
let container;
let root;

const settle = () => act(async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); });
const press = async (text) => {
  const element = [...document.body.querySelectorAll('button')].find((b) => b.textContent.includes(text));
  expect(element, text).toBeTruthy();
  await act(async () => { element.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
  await settle();
};
const savedStep = () => {
  const calls = global.fetch.mock.calls.filter(([url, options]) => url === '/api/auth-flows/steps/s1' && options?.method === 'PUT');
  return JSON.parse(calls[calls.length - 1][1].body);
};

beforeEach(async () => {
  global.fetch = vi.fn((url) => Promise.resolve({
    ok: true,
    json: () => Promise.resolve(String(url).endsWith('/flow/flow-1/steps') ? [STEP] : String(url).includes('/steps/') ? STEP : [FLOW]),
  }));
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  act(() => {
    root.render(<ManualAuthFlowModal show handleClose={() => {}} scopeTargetId={TARGET_ID} scopeTargetUrl="https://app.example.test" />);
  });
  await settle();
  const row = [...document.body.querySelectorAll('*')].reverse().find((e) => e.textContent === FLOW.name);
  await act(async () => { row.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
  await settle();
});

afterEach(() => {
  act(() => { root.unmount(); });
  container.remove();
  vi.restoreAllMocks();
});

// Every save used to store "needs nothing", so the question about the code was never answered by a person.
test('a save does not answer the question about a one-time code', async () => {
  expect(document.body.textContent).toContain('This step looks like it submits a code.');
  await press('Save');
  expect(savedStep()).not.toHaveProperty('interaction');
});

test('a person can say that a step needs no new code', async () => {
  await press('It needs no new code');
  expect(document.body.textContent).not.toContain('This step looks like it submits a code.');
  await press('Save');
  expect(savedStep().interaction).toEqual({ kind: 'none' });
});
