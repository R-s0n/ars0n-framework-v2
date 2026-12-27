import { createRoot } from 'react-dom/client';
import { act } from 'react';
import RequestFlowBuilderModal from './RequestFlowBuilderModal';

global.IS_REACT_ACT_ENVIRONMENT = true;

const target = { id: '0a11ce00-e8ca-41ac-9da3-000000000001', scope_target: 'https://app.example.com' };
const FLOW_ID = '3c92191a-739f-4378-b1c6-1a03fdceed28';
const FLOW = {
  id: FLOW_ID, name: 'Checkout as Bob', source: 'detected_flow', base_url: 'https://app.example.com',
  step_count: 3, enabled_count: 2, updated_at: '2026-09-08T01:09:31Z',
};
const raw = (line) => `${line} HTTP/1.1\r\nHost: app.example.com\r\n\r\n`;
const STEPS = [
  {
    id: 'step-1', step_order: 1, name: 'GET /login', enabled: true, raw_request: raw('GET /login'), response_status: 200,
    extractions: [{ name: 'csrf', source: 'body', source_key: '', pattern: 'csrf=(.*)', decode_as: 'none', optional: false }],
    conditions: [
      { when: 'status == 302', then: 'goto', target: 'step-3' },
      { when: 'status == 302', then: 'stop' },
      { when: '*', then: 'continue' },
    ],
  },
  { id: 'step-2', step_order: 2, name: 'Buy', enabled: true, raw_request: raw('POST /buy?t={{af:csrf}}&u={{af:user}}') },
  { id: 'step-3', step_order: 3, name: 'Later', enabled: false, raw_request: raw('GET /later') },
];
const DETECTED_ID = 'a57d7a76-daeb-4701-839e-1252ad8459cb~5~e0e9db8a-b697-4bee-b21b-dc08047c36dc';

describe('RequestFlowBuilderModal', () => {
  let container;
  let root;
  let calls;

  beforeEach(() => {
    vi.useFakeTimers();
    calls = [];
    global.fetch = vi.fn((url, init) => {
      const u = String(url);
      calls.push({ url: u, method: (init && init.method) || 'GET', body: init && init.body ? JSON.parse(init.body) : null });
      const detail = { flow: FLOW, steps: STEPS, preview: STEPS.map((s) => ({ step_id: s.id, enabled: s.enabled, in_scope: true, host: 'app.example.com', refusal: s.enabled ? '' : 'Not sent: this step is turned off.' })) };
      let data = {};
      if (u.endsWith(`/request-flow-builder/${target.id}/flows`)) data = { flows: [FLOW] };
      else if (u.includes('/replay-request/') && u.includes('/flows?')) {
        data = { flows: [
          { id: FLOW_ID, kind: 'built', name: 'Checkout as Bob', label: 'Built flow', request_count: 3 },
          { id: DETECTED_ID, kind: 'detected', name: '(Automated Flow Detected)', label: 'GET /shop', request_count: 4 },
        ] };
      } else if (u.endsWith('/replay')) {
        data = { ...detail, run: {
          run_id: 'run-1', outcome: 'stopped', stop_detail: 'A condition stopped it.', requests_sent: 1, executions: 1,
          trace: [{ sequence: 1, step_id: 'step-1', step_order: 1, step_name: 'GET /login', sent: true, status: 302, action: 'goto', action_target: 'step-3', action_target_name: 'Later', matched_when: 'status == 302', matched_condition: 0 }],
        } };
      } else if (u.endsWith(`/flow/${FLOW_ID}`)) data = detail;
      return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify(data)) });
    });
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => { root.unmount(); });
    container.remove();
    vi.useRealTimers();
  });

  const settle = async () => {
    for (let i = 0; i < 6; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await act(async () => { vi.advanceTimersByTime(400); await Promise.resolve(); });
    }
  };
  const open = async () => {
    await act(async () => {
      root.render(<RequestFlowBuilderModal show handleClose={() => {}} activeTarget={target} initialFlowId={FLOW_ID} />);
    });
    await settle();
  };
  const click = async (el) => { await act(async () => { el.click(); }); await settle(); };
  const pane = (name) => document.querySelector(`section[aria-label="${name}"]`);
  const button = (name) => Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === name);
  const stepRow = (i) => pane('Steps').querySelectorAll('.rfb-row')[i];
  const pick = async (el, value) => {
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(el, value);
      el.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await settle();
  };

  test('every step says what it needs, in words', async () => {
    await open();
    expect(stepRow(0).textContent).toContain('Reads csrf');
    expect(stepRow(0).textContent).toContain('3 conditions');
    expect(stepRow(1).textContent).toContain('1 value missing');
    expect(stepRow(2).querySelector('input[type="checkbox"]').checked).toBe(false);
    expect(document.body.textContent).toContain('Sends 2 of 3 steps to app.example.com');
    expect(document.body.textContent).toContain('1 step will not be sent, because no earlier step reads a value');
  });

  test('a condition is shown in words and saved as it was', async () => {
    await open();
    await click(stepRow(0).querySelector('.af-rq-open'));
    await click(document.getElementById('rfb-step-tab-conditions'));
    const panel = document.getElementById('rfb-step-panel-conditions');
    expect(panel.textContent).toContain('goes to step 3 (Later), which is turned off');
    expect(panel.textContent).toContain('Never used: condition 1 above it checks the same.');
    expect(panel.textContent).toContain('Otherwise');
    // Only the action of the second condition changes. The others go back to the server untouched.
    await pick(panel.querySelectorAll('select[aria-label="What the run does"]')[1], 'retry');
    expect(document.body.textContent).toContain('At most 3 times, 1 second apart');
    await click(button('Save step'));
    const saved = calls.find((c) => c.method === 'PUT');
    expect(saved.body.conditions).toEqual([
      { when: 'status == 302', then: 'goto', target: 'step-3' },
      { when: 'status == 302', then: 'retry' },
      { when: '*', then: 'continue' },
    ]);
    expect(saved.body.raw_request).toBe(STEPS[0].raw_request);
    expect(saved.body.raw_mode).toBe(false);
  });

  test('after a run the right pane shows the run, and the response is one click away', async () => {
    await open();
    expect(button('Last run')).toBeUndefined();
    await click(button('Run flow'));
    expect(pane('Response').textContent).toContain('Go to Later');
    expect(pane('Response').textContent).toContain('Run stopped');
    await click(stepRow(0).querySelector('.af-rq-open'));
    await click(button('Response'));
    expect(pane('Response').textContent).toContain('HTTP/1.1 200');
  });

  test('only detected flows can be copied, and one without a name goes by its first request', async () => {
    await open();
    await click(button('New flow'));
    await click(button('Copy a detected flow'));
    const rows = pane('Detected flows').querySelectorAll('.rfb-row');
    expect(Array.from(rows).map((row) => row.firstElementChild.textContent)).toEqual(['GET /shop']);
  });
});
