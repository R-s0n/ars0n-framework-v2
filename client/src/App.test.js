import React from 'react';
import { describe, test, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import App from './App';
import { AuthProvider } from './contexts/AuthContext';
import { ConfirmProvider, ToastProvider } from './components/ui';
import { cancelAllScanPolls } from './utils/scanPolling';

vi.mock('./modals/TrimRecordsModal', () => ({
  default: ({ onRecordsDeleted }) => <button type="button" onClick={onRecordsDeleted}>Records deleted</button>,
}));

const url = (id, name, active = false) => ({ id, type: 'URL', scope_target: name, active });
const company = (id, name, active = false) => ({ id, type: 'Company', scope_target: name, active });
const wildcard = (id, name, active = false) => ({ id, type: 'Wildcard', scope_target: name, active });

let server;
let writes;

// A small server: exact paths answer from `server`, everything else answers an empty object.
function installFetch() {
  writes = [];
  vi.stubGlobal('fetch', vi.fn(async (input, init = {}) => {
    const path = String(input).replace(/^https?:\/\/[^/]+/, '');
    const method = init.method || 'GET';
    if (method !== 'GET') writes.push({ method, path, body: init.body ? JSON.parse(init.body) : null });
    const key = `${method} ${path.split('?')[0]}`;
    let answer = server[key];
    if (typeof answer === 'function') answer = await answer(init.body ? JSON.parse(init.body) : null);
    if (answer === undefined && path.split('?')[0].endsWith('/target-urls')) answer = [];
    const { status = 200, body = answer ?? {}, headers = {} } = answer && answer.status ? answer : {};
    return {
      ok: status < 400,
      status,
      statusText: '',
      headers: { get: (name) => headers[name] ?? 'application/json' },
      json: async () => structuredClone(body),
      text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
    };
  }));
}

async function renderApp(targets, hash = '#/', answers = {}) {
  let list = targets;
  server = {
    'GET /api/scopetarget/read': () => list,
    'POST /api/scopetarget/add': (body) => {
      list = [...list, { id: `t-${list.length}`, active: false, ...body }];
      return {};
    },
    ...Object.fromEntries(targets.map((t) => [
      `DELETE /api/scopetarget/delete/${t.id}`,
      () => {
        list = list.filter((x) => x.id !== t.id);
        return {};
      },
    ])),
    ...answers,
  };
  installFetch();
  window.history.replaceState(null, '', hash);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    render(
      <ToastProvider>
        <ConfirmProvider>
          <QueryClientProvider client={client}>
            <AuthProvider>
              <App />
            </AuthProvider>
          </QueryClientProvider>
        </ConfirmProvider>
      </ToastProvider>
    );
  });
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  window.scrollTo = () => {};
  ['log', 'warn', 'error'].forEach((k) => vi.spyOn(console, k).mockImplementation(() => {}));
});

afterEach(() => {
  cancelAllScanPolls();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const A = url('t-a', 'https://a.example', true);
const B = url('t-b', 'https://b.example');
const C = url('t-c', 'https://c.example');
const targetBar = () => screen.getByRole('button', { name: /^Switch scope target/ });
const click = (el) => act(async () => { fireEvent.click(el); });
const openTarget = async (name) => {
  await click(targetBar());
  await click(await screen.findByText(name));
  await waitFor(() => expect(targetBar()).toHaveAccessibleName(new RegExp(name.replace(/[*.]/g, '\\$&'))));
};
const deferred = () => {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
};

// The loop waits several seconds between its steps, so its clock is a fake one.
async function startSlowburn() {
  await click(await screen.findByRole('radio', { name: 'Slowburn' }, { timeout: 4000 }));
  fireEvent.change(screen.getByLabelText('HackerOne API key'), { target: { value: 'me:token' } });
  await click(screen.getByRole('button', { name: 'Verify key' }));
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  onTestFinished(() => { vi.useRealTimers(); });
  await click(screen.getByRole('button', { name: /^Start Slowburn/ }));
  return {
    pass: (seconds) => act(async () => { await vi.advanceTimersByTimeAsync(seconds * 1000); }),
    cancel: async () => {
      await click(screen.getByRole('button', { name: 'Cancel Slowburn' }));
      await click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel Slowburn' }));
    },
  };
}

describe('App', () => {
  test('Add scope target works on the first click with the preselected type', async () => {
    await renderApp([A]);
    await click(screen.getByRole('button', { name: 'Add scope target' }));
    // The dialog is a lazy chunk; loading it can take over a second on a busy machine.
    const dialog = await screen.findByRole('dialog', {}, { timeout: 4000 });
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await waitFor(() => expect(writes).toContainEqual(expect.objectContaining({
      path: '/api/scopetarget/add',
      body: expect.objectContaining({ type: 'Wildcard', scope_target: '*.new.example' }),
    })));
  });

  test.each([
    ['#/url/overview'],
    ['#/url/archive-js-mining'],
  ])('a job link in Activity for another target opens its section and sets the title, from %s', async (from) => {
    localStorage.setItem('ars0n.workspace.lastSection.t-b', 'endpoints');
    await renderApp([A, B], from, {
      'GET /api/activity': {
        server_time: new Date().toISOString(),
        running_count: 1,
        items: [{
          key: 'gau_url:r-1',
          kind: 'gau_url',
          tool: 'gau',
          label: 'GAU',
          workflow: 'url',
          section: 'url/archive-js-mining',
          run_id: 'r-1',
          scope_target: { id: 't-b', name: 'https://b.example', type: 'URL', restricted: false },
          state: 'running',
          started_at: new Date().toISOString(),
          cancel: { allowed: false },
        }],
      },
    });
    await click(await screen.findByRole('button', { name: 'Activity, 1 running' }));
    const drawer = document.getElementById('af-activity-drawer');
    await click(within(drawer).getByRole('button', { name: 'Expand https://b.example' }));
    const link = drawer.querySelector('a[href="#/url/archive-js-mining"]');
    await click(link);
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/b\.example/));
    await waitFor(() => expect(document.title).toMatch(/^Archive and JavaScript mining .* https:\/\/b\.example /));
    expect(window.location.hash).toBe('#/url/archive-js-mining?t=t-b');
  });

  test('a bulk delete that includes the active target ends on a target that still exists', async () => {
    await renderApp([A, B, C], '#/targets');
    await click(await screen.findByRole('checkbox', { name: 'Select https://a.example' }));
    await click(screen.getByRole('checkbox', { name: 'Select https://b.example' }));
    await click(screen.getByRole('button', { name: 'Delete 2 targets' }));
    const confirm = screen.getAllByRole('button', { name: /^Delete 2 / }).pop();
    await click(confirm);
    await waitFor(() => expect(writes.filter((w) => w.method === 'DELETE')).toHaveLength(2));
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/c\.example/));
    expect(window.location.hash).toBe('#/targets');
  });

  test('a click on a target on the Scope targets page opens its workspace', async () => {
    localStorage.setItem('ars0n.workspace.lastSection.t-b', 'endpoints');
    await renderApp([A, B], '#/targets');
    await click(await screen.findByText('https://b.example'));
    await waitFor(() => expect(window.location.hash).toBe('#/url/endpoints?t=t-b'));
    await waitFor(() => expect(document.title).toContain('https://b.example'));
  });

  test('the auto-filled Nuclei list of a Wildcard target is saved at the first Run, not on load', async () => {
    let live = [{ url: 'https://one.example.com' }];
    await renderApp([wildcard('t-w', '*.example.com', true)], '#/wildcard/nuclei', {
      'GET /api/nuclei-config/t-w': { targets: [], templates: ['cves'], severities: ['high'], created_at: null },
      'GET /api/scopetarget/t-w/wildcard-nuclei-targets': () => ({ targets: live }),
      'POST /api/scopetarget/t-w/scans/nuclei/start': { scan_id: 'n-1' },
      'GET /api/nuclei-scan/n-1/status': { scan_id: 'n-1', status: 'running' },
    });
    const run = await screen.findByRole('button', { name: /^(Run|Scan|Start)/ });
    await waitFor(() => expect(run).toBeEnabled());
    expect(writes.filter((w) => w.path.startsWith('/api/nuclei-config'))).toEqual([]);

    live = [...live, { url: 'https://two.example.com' }];
    await click(run);
    await waitFor(() => expect(writes.at(-1).path).toBe('/api/scopetarget/t-w/scans/nuclei/start'));
    const saved = writes.filter((w) => w.path === '/api/nuclei-config/t-w');
    expect(saved).toHaveLength(1);
    expect(saved[0].body).toMatchObject({
      targets: ['https://one.example.com', 'https://two.example.com'],
      templates: ['cves'],
      target_mode: 'httpx',
    });
  });

  test('httpx settings of one target are not sent for another target without settings', async () => {
    await renderApp(
      [wildcard('t-1', '*.one.example', true), wildcard('t-2', '*.two.example')],
      '#/wildcard/consolidate-round-1',
      {
        'GET /api/httpx-config/t-1': { customHeaders: 'X-Test: one' },
        'GET /api/consolidated-subdomains/t-2': { subdomains: ['a.two.example'], count: 1 },
        'POST /api/httpx/run': { scan_id: 'h-1' },
      }
    );
    localStorage.setItem('ars0n.workspace.lastSection.t-2', 'consolidate-round-1');
    await openTarget('*.two.example');
    const probe = await screen.findByRole('button', { name: 'Probe' });
    await waitFor(() => expect(probe).toBeEnabled());
    await click(probe);
    await waitFor(() => expect(writes.some((w) => w.path === '/api/httpx/run')).toBe(true));
    expect(writes.find((w) => w.path === '/api/httpx/run').body).not.toHaveProperty('config');
  });

  test('IP/Port results of one target do not show on another target, by a switch or a delete', async () => {
    const scan = { scan_id: 'ip-1', status: 'success', live_web_servers_found: 12, created_at: '2026-12-26T10:00:00Z' };
    const start = () => renderApp(
      [company('c-1', 'One Corp', true), company('c-2', 'Two Corp')],
      '#/company/live-web-servers',
      {
        'GET /api/scopetarget/c-1/scans/ip-port': { scans: [scan] },
        'GET /api/ip-port-scan/status/ip-1': { status: 200, body: scan },
        'GET /api/scopetarget/c-2/scans/ip-port': { status: 500 },
        ...Object.fromEntries(['c-1', 'c-2'].map((id) => [
          `GET /api/consolidated-network-ranges/${id}`,
          { network_ranges: [{ cidr_block: '192.0.2.0/24' }], count: 1 },
        ])),
      }
    );
    localStorage.setItem('ars0n.workspace.lastSection.c-2', 'live-web-servers');
    await start();
    await screen.findByText(/12 live web servers/);
    await openTarget('Two Corp');
    await waitFor(() => expect(window.location.hash).toBe('#/company/live-web-servers?t=c-2'));
    await waitFor(() => expect(screen.getAllByText(/Not run yet/).length).toBeGreaterThan(0));
    expect(screen.queryByText(/12 live web servers/)).toBeNull();
    cleanup();

    await start();
    await screen.findByText(/12 live web servers/);
    await click(targetBar());
    await click(screen.getByRole('link', { name: /Manage scope targets/ }));
    await click(await screen.findByRole('checkbox', { name: 'Select One Corp' }));
    await click(screen.getByRole('button', { name: 'Delete 1 target' }));
    await click(screen.getAllByRole('button', { name: /^Delete / }).pop());
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/Two Corp/));
    await click(screen.getByRole('link', { name: 'Workspace' }));
    await waitFor(() => expect(screen.getAllByText(/Not run yet/).length).toBeGreaterThan(0));
    expect(screen.queryByText(/12 live web servers/)).toBeNull();
  });

  test('the switcher opens in place, and choosing a target from another page opens its workspace', async () => {
    await renderApp([A, B], '#/global-scans');
    expect(document.title).toBe('Global scans \u00b7 Ars0n Framework');
    await click(targetBar());
    expect(window.location.hash).toBe('#/global-scans');
    await click(screen.getByRole('option', { name: 'https://b.example' }));
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/b\.example/));
    await waitFor(() => expect(window.location.hash).toBe('#/url/overview?t=t-b'));
  });

  test('an answer for the old target that arrives after a switch is dropped', async () => {
    const late = deferred();
    await renderApp([A, B], '#/url/overview', {
      'GET /api/consolidated-endpoints/t-a/count': () => late.promise,
      'GET /api/consolidated-endpoints/t-b/count': { status: 500 },
    });
    localStorage.setItem('ars0n.workspace.lastSection.t-b', 'endpoints');
    await openTarget('https://b.example');
    await waitFor(() => expect(window.location.hash).toBe('#/url/endpoints?t=t-b'));
    await act(async () => {
      late.resolve({ count: 4321 });
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.queryByText(/4,321/)).toBeNull();
  });

  test('a probe that runs on the old target raises no finish message on the new one', async () => {
    await renderApp([A, B], '#/url/attack-vectors', {
      'GET /api/attack-vectors/t-a/reflection-probe/status': { run: { status: 'running' } },
      'GET /api/triage/t-a/run/status': { run: { run_id: 'r-1', status: 'running' } },
    });
    localStorage.setItem('ars0n.workspace.lastSection.t-b', 'attack-vectors');
    await openTarget('https://b.example');
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    expect(screen.queryByText('Reflection probe complete')).toBeNull();
    expect(screen.queryByText('Investigate finished')).toBeNull();
  });

  test('leaving a target while Amass runs on it stays on the new target and reports no finish', async () => {
    const run = (id, status) => [{ scan_id: id, status, created_at: '2026-12-26T10:00:00Z' }];
    await renderApp([wildcard('t-a', '*.a.example', true), wildcard('t-b', '*.b.example')], '#/wildcard/overview', {
      'GET /api/scopetarget/t-a/scans/amass': run('m-1', 'running'),
      'GET /api/scopetarget/t-b/scans/amass': run('m-0', 'success'),
      // The server still calls the old target active, as while the switch is being saved.
      'POST /api/scopetarget/t-b/activate': () => new Promise(() => {}),
    });
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    await openTarget('*.b.example');
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(targetBar()).toHaveAccessibleName(/b\.example/);
    expect(screen.queryByText(/Amass Enum.*(complete|finished)/i)).toBeNull();
  });

  test('a list that loads during a switch does not bring the old target back', async () => {
    await renderApp([A, B], '#/targets');
    const list = deferred();
    server['GET /api/scopetarget/read'] = () => list.promise;
    await click(screen.getAllByRole('button', { name: 'Add scope target' })[0]);
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await click(screen.getByText('https://b.example'));
    await act(async () => { list.resolve([A, B]); });
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/b\.example/));
  });

  const requests = () => fetch.mock.calls.map(([input]) => String(input));

  test('a link to a target opens that target first, and asks nothing about the one the server calls active', async () => {
    await renderApp([A, B], '#/url/endpoints?t=t-b');
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/b\.example/));
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(window.location.hash).toBe('#/url/endpoints?t=t-b');
    expect(requests().filter((path) => path.includes('t-a'))).toEqual([]);
    expect(requests().some((path) => path === '/api/consolidated-endpoints/t-b/count')).toBe(true);
    expect(writes.filter((w) => w.path.endsWith('/activate')).map((w) => w.path)).toEqual(['/api/scopetarget/t-b/activate']);
  });

  test('a list refresh keeps the open target when another window made a different one active', async () => {
    await renderApp([A, B], '#/targets');
    server['GET /api/scopetarget/read'] = () => [{ ...A, active: false }, { ...B, active: true }];
    await click(screen.getAllByRole('button', { name: 'Add scope target' })[0]);
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await waitFor(() => expect(writes.some((w) => w.path === '/api/scopetarget/add')).toBe(true));
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(targetBar()).toHaveAccessibleName(/a\.example/);
  });

  test('a target that could not be saved shows what the api says, and stays in the form', async () => {
    const message = 'The database is not answering. Try again in a moment.';
    await renderApp([A], '#/targets', {
      'POST /api/scopetarget/add': () => ({ status: 503, body: { error: 'database_unavailable', message } }),
    });
    await click(screen.getAllByRole('button', { name: 'Add scope target' })[0]);
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    expect(await within(dialog).findByText(message)).toBeInTheDocument();
    expect(within(dialog).getByRole('textbox')).toHaveValue('*.new.example');
  });

  test('the Metadata card of a Company target is filled again after a reload', async () => {
    const scan = { scan_id: 'ip-1', status: 'success', live_web_servers_found: 12, created_at: '2026-12-26T10:00:00Z' };
    await renderApp([company('c-1', 'One Corp', true)], '#/company/live-web-servers', {
      'GET /api/scopetarget/c-1/scans/ip-port': { scans: [scan] },
      'GET /api/ip-port-scan/status/ip-1': { status: 200, body: scan },
      'GET /api/consolidated-network-ranges/c-1': { network_ranges: [{ cidr_block: '192.0.2.0/24' }], count: 1 },
      'GET /api/ip-port-scan/ip-1/metadata-scans': [
        { scan_id: 'md-1', status: 'success', created_at: '2026-12-26T11:00:00Z', total_urls: 12, processed_urls: 12 },
      ],
    });
    await waitFor(() => expect(requests()).toContain('/api/ip-port-scan/ip-1/metadata-scans'));
    const card = document.querySelector('[data-card="company/live-web-servers/pipeline"]');
    await waitFor(() => expect(card).toHaveTextContent('Captured'));
  });

  test('the CeWL card and the list on the left follow the run that tries the words, until it is over', async () => {
    const at = '2026-12-26T10:00:00Z';
    let words = 'running';
    let ended = false;
    let readsAfterTheEnd = 0;
    let tries = 'pending';
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    onTestFinished(() => { vi.useRealTimers(); });
    const pass = (seconds) => act(async () => { await vi.advanceTimersByTimeAsync(seconds * 1000); });
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/brute-force', {
      'GET /api/scopetarget/t-w/scans/cewl': () => {
        ended = words === 'success';
        return [{ scan_id: 'w-1', status: words, created_at: at }];
      },
      // The first answer after CeWL ended comes too early for the second run.
      'GET /api/api/scope-targets/t-w/shufflednscustom-scans': () => {
        if (ended) readsAfterTheEnd += 1;
        return readsAfterTheEnd > 1
          ? [{ scan_id: 'd-1', status: tries, created_at: at, result: tries === 'completed' ? 'a.x.example\nb.x.example' : null }]
          : [];
      },
    });
    const card = () => document.querySelector('[data-card="wildcard/brute-force/cewl"]');
    const row = () => document.querySelector('.af-rail-item[aria-current="page"]');
    await pass(1);
    expect(card()).toHaveTextContent('CeWL');
    expect(within(card()).getByRole('button', { name: /Cancel/ })).toBeInTheDocument();
    expect(row()).toHaveTextContent(/running/i);

    words = 'success';
    await pass(12);
    expect(card()).toHaveTextContent('CeWL');
    expect(within(card()).getByRole('button', { name: /Cancel/ })).toBeInTheDocument();
    expect(row()).toHaveTextContent(/running|queued/i);

    tries = 'completed';
    await pass(6);
    expect(within(card()).queryByRole('button', { name: /Cancel/ })).toBeNull();
    expect(card()).toHaveTextContent(/2 subdomains/i);
    expect(row()).not.toHaveTextContent(/running|queued/i);
  });

  test('the Amass card counts the cloud domains of the last scan', async () => {
    const scan = { scan_id: 'm-1', status: 'success', created_at: '2026-12-26T10:00:00Z' };
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/active-enumeration', {
      'GET /api/scopetarget/t-w/scans/amass': [scan],
      'GET /api/amass/m-1/cloud': { aws_domains: ['a.cloud.example', 'b.cloud.example'], azure_domains: null, gcp_domains: null },
      'GET /api/amass/m-1/subdomain': ['www.x.example'],
      'GET /api/amass/m-1/dns': [],
    });
    const card = document.querySelector('[data-card="wildcard/active-enumeration/amass"]');
    await waitFor(() => expect(card).toHaveTextContent(/(2\s*Cloud domains|Cloud domains\s*2)/i));
  });

  test.each([
    ['an admin', 'admin', 1],
    ['a member', 'member', 0],
  ])('the key cards show %s which key is missing', async (_, role, links) => {
    await renderApp([company('c-1', 'One Corp', true)], '#/company/root-domains-api-key', {
      'GET /api/auth/status': { authenticated: true, user: { id: 'u-1', role } },
      'GET /api/api/api-keys': { status: 403, body: { error: 'forbidden' } },
      'GET /api/api/api-keys/status': [
        ...['SecurityTrails', 'GitHub', 'Censys'].map((tool_name) => ({ tool_name, has_key: true })),
        { tool_name: 'Shodan', has_key: false },
      ],
    });
    await waitFor(() => expect(screen.queryByText(/Needs a SecurityTrails API key/)).toBeNull());
    expect(screen.getByText(/Needs a .* API key/)).toHaveTextContent(/Shodan/);
    expect(screen.queryAllByText(/Ask an admin to add one/)).toHaveLength(1 - links);
    expect(screen.queryAllByRole('button', { name: 'Add key' })).toHaveLength(links);
    expect(screen.queryAllByRole('button', { name: 'API keys' })).toHaveLength(links);
  });

  test('an Auto scan the server refuses shows the reason', async () => {
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/overview', {
      'POST /api/api/auto-scan/session/start': {
        status: 409,
        body: { error: 'auto_scan_already_running', message: 'Auto scan is already running on this target.' },
      },
    });
    await click(screen.getAllByRole('button', { name: 'Auto scan' })[0]);
    expect((await screen.findAllByText('Auto scan is already running on this target.')).length).toBeGreaterThan(0);
  });

  test('Cancel Wildfire stops the scan of its own target when another one is open, and leaving the tab warns', async () => {
    const W1 = wildcard('w-1', '*.one.example', true);
    const W2 = wildcard('w-2', '*.two.example');
    const leave = () => {
      const event = new Event('beforeunload', { cancelable: true });
      window.dispatchEvent(event);
      return event.defaultPrevented;
    };
    await renderApp([W1, W2, B], '#/global-scans', {
      'POST /api/api/auto-scan/session/start': { session_id: 's-1' },
      'GET /api/api/auto-scan/sessions': [{ id: 's-1', status: 'running', scope_target_id: 'w-1' }],
      'GET /api/api/auto-scan-state/w-1': { current_step: 'amass' },
      'POST /api/api/auto-scan/session/s-1/cancel': { success: true },
    });
    expect(leave()).toBe(false);
    await click(await screen.findByRole('button', { name: /^Start Wildfire/ }));
    await waitFor(() => expect(writes).toContainEqual(expect.objectContaining({
      path: '/api/api/auto-scan/session/start', body: expect.objectContaining({ scope_target_id: 'w-1' }),
    })), { timeout: 6000 });
    expect(leave()).toBe(true);

    await act(async () => { window.location.hash = '#/url/overview?t=t-b'; });
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/b\.example/));
    await act(async () => { window.location.hash = '#/global-scans'; });
    await click(await screen.findByRole('button', { name: 'Cancel Wildfire' }));
    const dialog = await screen.findByRole('dialog');
    await click(within(dialog).getByRole('button', { name: 'Cancel Wildfire' }));
    await waitFor(() => expect(writes.map((w) => w.path)).toContain('/api/api/auto-scan/session/s-1/cancel'));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Cancel Wildfire' })).toBeNull(), { timeout: 6000 });
    // The warning goes in an effect after the button is gone.
    await waitFor(() => expect(leave()).toBe(false));
    expect(writes.filter((w) => w.path.endsWith('/session/start'))).toHaveLength(1);
  }, 20000);

  test('Slowburn scans the wildcards of a program one after the other, and Cancel stops the running one', async () => {
    const scope = (asset_type, asset_identifier, eligible_for_submission = true) => ({
      type: 'structured-scope', attributes: { asset_type, asset_identifier, eligible_for_submission },
    });
    const step = { 't-1': 'idle', 't-2': 'idle' };
    const rulesAtStart = [];
    await renderApp([wildcard('w-1', '*.mine.example', true)], '#/global-scans', {
      'POST /api/api/hackerone/test-key': { success: true },
      'GET /api/api/hackerone/programs': { data: [{ id: '1', attributes: { handle: 'example', offers_bounties: true } }], links: {} },
      'GET /api/api/hackerone/program': {
        relationships: { structured_scopes: { data: [
          scope('URL', 'www.example.test'),
          scope('URL', 'help.one.example', false),
          scope('WILDCARD', '*.one.example,https://*.two.example/*'),
          scope('WILDCARD', 'shop*.three.example'),
        ] } },
      },
      'POST /api/scope-rules/from-import': { entries: [{ entry: 'help.one.example', rules: [{
        type: 'Wildcard', scope_target: '*.one.example', stored_as: '*.one.example', typed: '!help.one.example', effect: 'deny',
      }] }] },
      'POST /api/scope-rules': {},
      'POST /api/api/auto-scan/session/start': (body) => {
        // What is out of scope has its rule before the first request.
        rulesAtStart.push(writes.filter((w) => w.path === '/api/scope-rules').map((w) => `${w.body.typed} ${w.body.scope_target_id}`));
        step[body.scope_target_id] = 'amass';
        return { session_id: `s-${body.scope_target_id}` };
      },
      'GET /api/api/auto-scan-state/t-1': () => ({ current_step: step['t-1'] }),
      'GET /api/api/auto-scan-state/t-2': () => ({ current_step: step['t-2'] }),
      'GET /api/api/auto-scan/sessions': () => (step['t-2'] === 'amass'
        ? [{ id: 's-t-2', status: 'running', scope_target_id: 't-2' }] : []),
      'POST /api/api/auto-scan/session/s-t-2/cancel': { success: true },
      'GET /api/consolidated-subdomains/t-1': { count: 3, subdomains: ['a.one.example', 'b.one.example', 'c.one.example'] },
      'GET /api/scopetarget/t-1/scans/httpx': {
        scans: [{ scan_id: 'h-1', status: 'success', created_at: '2026-12-26T10:00:00Z', result_count: 2 }],
      },
    });
    const of = (end) => writes.filter((w) => w.path.endsWith(end)).map((w) => w.body?.scope_target ?? w.body?.scope_target_id);
    const { pass, cancel } = await startSlowburn();
    await pass(10);
    expect(of('/scopetarget/add')).toEqual(['*.one.example']);
    expect(screen.getByText(/Left out shop\*\.three\.example: A star can only stand in front/)).toBeInTheDocument();
    expect(of('/session/start')).toEqual(['t-1']);
    expect(rulesAtStart).toEqual([['!help.one.example t-1']]);

    step['t-1'] = 'completed';
    await pass(15);
    expect(screen.getByText(/one\.example results - 3 subdomains, 2 live servers/)).toBeInTheDocument();
    expect(of('/scopetarget/add')).toEqual(['*.one.example', '*.two.example']);
    expect(of('/session/start')).toEqual(['t-1', 't-2']);

    await cancel();
    await pass(15);
    expect(of('/cancel')).toHaveLength(1);
    expect(writes.at(-1).path).toBe('/api/api/auto-scan/session/s-t-2/cancel');
    expect(screen.queryByRole('button', { name: 'Cancel Slowburn' })).toBeNull();
    expect(of('/session/start')).toHaveLength(2);
  }, 20000);

  test('Slowburn pauses before it asks HackerOne for another program', async () => {
    let asked = 0;
    await renderApp([wildcard('w-1', '*.mine.example', true)], '#/global-scans', {
      'POST /api/api/hackerone/test-key': { success: true },
      'GET /api/api/hackerone/programs': () => {
        asked += 1;
        if (asked > 50) throw new Error('too many requests');
        return { data: [{ id: '1', attributes: { handle: 'example', offers_bounties: false } }], links: {} };
      },
    });
    const { pass, cancel } = await startSlowburn();
    await pass(5);
    expect(asked).toBeGreaterThan(1);
    expect(asked).toBeLessThan(10);
    await cancel();
    await pass(5);
    expect(screen.queryByRole('button', { name: 'Cancel Slowburn' })).toBeNull();
  }, 20000);

  test('Slowburn waits as long as HackerOne asks, and stops when the key is refused', async () => {
    let asked = 0;
    let refusal = { status: 429, body: { message: 'HackerOne got too many requests.', hackerone_status: 429 }, headers: { 'Retry-After': '90' } };
    await renderApp([wildcard('w-1', '*.mine.example', true)], '#/global-scans', {
      'POST /api/api/hackerone/test-key': { success: true },
      'GET /api/api/hackerone/programs': () => {
        asked += 1;
        return refusal;
      },
    });
    const { pass } = await startSlowburn();
    await pass(85);
    expect(asked).toBe(1);
    refusal = { status: 502, body: { message: 'HackerOne did not accept this API key.', hackerone_status: 401 } };
    await pass(30);
    expect(asked).toBe(2);
    expect(screen.queryByRole('button', { name: 'Cancel Slowburn' })).toBeNull();
  }, 20000);

  test('a target that is added is opened, also from another page', async () => {
    await renderApp([A], '#/targets');
    await click((await screen.findAllByRole('button', { name: /Add scope target/ }))[0]);
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Scope target'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await waitFor(() => expect(targetBar()).toHaveAccessibleName(/new\.example/));
    expect(window.location.hash).toMatch(/^#\/wildcard\/.*t=t-1$/);
  });

  test('the first target of an empty list is opened too', async () => {
    await renderApp([], '#/targets');
    await click((await screen.findAllByRole('button', { name: /Add scope target/ }))[0]);
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Scope target'), { target: { value: '*.new.example' } });
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await waitFor(() => expect(window.location.hash).toMatch(/^#\/wildcard\/.*t=t-0$/));
  });

  test('Send to URL populator fills in one URL per line', async () => {
    const scan = {
      scan_id: 'h-1',
      status: 'success',
      created_at: '2026-12-26T10:00:00Z',
      result: { Valid: true, String: ['one', 'two'].map((n) => JSON.stringify({ url: `https://${n}.x.example` })).join('\n') },
    };
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/consolidate-round-1', {
      'GET /api/consolidated-subdomains/t-w': { subdomains: ['one.x.example'], count: 1 },
      'GET /api/scopetarget/t-w/scans/httpx': { scans: [scan] },
      'GET /api/httpx/h-1': { status: 200, body: scan },
    });
    const results = await screen.findByRole('button', { name: 'Live web servers' });
    await waitFor(() => expect(results).toBeEnabled());
    await click(results);
    await click((await screen.findAllByRole('button', { name: 'Send to URL populator' }))[0]);
    await waitFor(() => expect(window.location.hash).toBe('#/tools'));
    const box = await waitFor(() => screen.getAllByRole('textbox').find((el) => /one\.x/.test(el.value)));
    expect(box.value).toBe('https://one.x.example\nhttps://two.x.example');
  });

  test('Send to URL populator in the Metadata window closes that window', async () => {
    const scan = { scan_id: 'md-1', status: 'success', created_at: '2026-12-26T10:00:00Z' };
    const url = { id: 'u-1', url: 'https://one.x.example', status_code: 200, title: 'One' };
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/decision-point', {
      'GET /api/scopetarget/t-w/scans/metadata': [scan],
      'GET /api/metadata/md-1': { status: 200, body: scan },
      'GET /api/api/scope-targets/t-w/target-urls': [url],
    });
    const card = within(document.querySelector('[data-card="wildcard/decision-point/metadata"]'));
    await waitFor(() => expect(card.getByRole('button', { name: /^Results/ })).toBeEnabled());
    await click(card.getByRole('button', { name: /^Results/ }));
    await click((await screen.findAllByRole('button', { name: 'Send to URL populator' }))[0]);
    await waitFor(() => expect(window.location.hash).toBe('#/tools'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  test('a tool that is switched off in Auto scan can be started while Auto scan runs', async () => {
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/subdomain-scraping', {
      'GET /api/api/auto-scan-state/t-w': { current_step: 'amass' },
      'GET /api/api/auto-scan/sessions': [{
        id: 's-1',
        status: 'running',
        scope_target_id: 't-w',
        started_at: new Date().toISOString(),
        config_snapshot: { amass: true, sublist3r: true, gau: false },
      }],
    });
    const card = (tool) => within(document.querySelector(`[data-card="wildcard/subdomain-scraping/${tool}"]`));
    await waitFor(() => expect(card('sublist3r').getByText(/^Waiting for Amass/)).toBeInTheDocument());
    expect(card('gau').queryByText(/^Waiting for/)).toBeNull();
    expect(card('gau').getByRole('button', { name: /^(Run|Scan|Start)/ })).toBeEnabled();
  });

  test('the history of a URL crawler shows the endpoints its summary names', async () => {
    const run = (id, result) => ({ scan_id: id, status: 'success', result, created_at: '2026-12-26T10:00:00Z' });
    await renderApp([A], '#/url/live-crawling', {
      'GET /api/scopetarget/t-a/scans/katana-url': [
        run('k-1', 'Found 700 direct endpoints and 75 adjacent endpoints with parameters'),
      ],
    });
    const card = within(document.querySelector('[data-card="url/live-crawling/katana-url"]'));
    await click(await card.findByRole('button', { name: /More actions for Katana/i }));
    await click(await screen.findByRole('menuitem', { name: /^History/ }));
    expect(await within(await screen.findByRole('dialog')).findByText('775')).toBeInTheDocument();
  });

  test('httpx settings that the server refused are neither called saved nor used', async () => {
    await renderApp([wildcard('t-w', '*.x.example', true)], '#/wildcard/consolidate-round-1', {
      'GET /api/consolidated-subdomains/t-w': { subdomains: ['one.x.example'], count: 1 },
      'GET /api/httpx-config/undefined': { status: 500 },
      'POST /api/httpx-config/t-w': { status: 500 },
      'POST /api/httpx/run': { scan_id: 'h-1' },
    });
    await click(await screen.findByRole('button', { name: 'Configure' }));
    const dialog = within(await screen.findByRole('dialog'));
    const number = await waitFor(() => dialog.getAllByRole('spinbutton')[0]);
    fireEvent.change(number, { target: { value: '77' } });
    await click(dialog.getByRole('button', { name: /^Save/ }));
    expect(await dialog.findByText('Could not save the httpx settings.')).toBeInTheDocument();
    await click(screen.getByRole('button', { name: 'Probe', hidden: true }));
    await waitFor(() => expect(writes.some((w) => w.path === '/api/httpx/run')).toBe(true));
    expect(writes.find((w) => w.path === '/api/httpx/run').body).not.toHaveProperty('config');
  });

  test('after trimming records the cards of every company tool are read again', async () => {
    const slugs = ['amass-intel', 'metabigor-company', 'ctl-company', 'shodan-company', 'katana-company'];
    const read = new Set();
    await renderApp([company('t-co', 'Example', true)], '#/company/consolidate-root-domains', Object.fromEntries(
      slugs.map((slug) => [`GET /api/scopetarget/t-co/scans/${slug}`, () => {
        read.add(slug);
        return [];
      }])
    ));
    await screen.findByText('Trim root domains');
    await click(screen.getAllByRole('button', { name: 'Open' })[0]);
    const done = await screen.findByRole('button', { name: 'Records deleted' }, { timeout: 4000 });
    read.clear();
    await click(done);
    await waitFor(() => expect([...read].sort()).toEqual([...slugs].sort()));
  });

  test('Run again on Investigate starts it when its question is already on screen', async () => {
    const finished = '2026-12-30T23:50:12Z';
    await renderApp([company('t-co', 'Northwind', true)], '#/company/consolidate-root-domains', {
      'GET /api/consolidated-company-domains/t-co': { domains: ['northwind.example', 'nw.example'], count: 2 },
      'GET /api/scopetarget/t-co/scans/investigate': [
        { scan_id: 'inv-old', status: 'success', result: '[]', created_at: finished },
      ],
      'GET /api/scopetarget/t-co/wildcard-candidates': {
        confirmed: null,
        suggestions: [{ domain: 'northwind.example', names: 880 }],
        run: { scan_id: 'inv-old', status: 'success', finished_at: finished, legacy: true },
        counts: { unchecked: 2, all: 2 },
        domains: [],
      },
      'GET /api/scopetarget/t-co/progress': {
        target_id: 't-co',
        percent: 40,
        lessons: [{
          path: 'x',
          state: 'open',
          steps: [{ key: 'company/consolidate-root-domains/investigate', state: 'done' }],
        }],
      },
      'POST /api/investigate/run': { scan_id: 'inv-new' },
    });
    await screen.findByRole('button', { name: 'Investigate 2 domains' });
    await waitFor(() => expect(screen.getByRole('radio', { name: /^northwind\.example/ })).toBeChecked());
    await click(await screen.findByRole('button', { name: 'More actions for Investigate' }));
    await click(await screen.findByRole('menuitem', { name: 'Run again' }));
    await waitFor(() => expect(writes.find((w) => w.path === '/api/investigate/run')?.body).toEqual({
      scope_target_id: 't-co',
      confirmed_domain: 'northwind.example',
    }));
  });

  test('a refused Detect flows start says why and keeps the last run on the card', async () => {
    let start = { status: 200, body: { run_id: 'r-1', status: 'running' } };
    await renderApp([A], '#/url/request-flows', {
      'POST /api/flow-detection/t-a/run': () => start,
      'GET /api/flow-detection/t-a/status': {
        status: 200, body: { status: 'completed', run_id: 'r-1', started_at: '2026-12-01T10:00:00Z' },
      },
    });
    const detect = await screen.findByRole('button', { name: 'Detect flows' });
    const card = detect.closest('[data-card]');
    await click(detect);
    await waitFor(() => expect(card).toHaveTextContent('Completed'));

    start = { status: 400, body: { message: 'No endpoint is in scope.' } };
    await click(within(card).getByRole('button', { name: /More actions for Request flow replay/i }));
    await click(await screen.findByRole('menuitem', { name: 'Run again' }));
    expect(await screen.findByText('No endpoint is in scope.')).toBeInTheDocument();
    expect(card).toHaveTextContent('Completed');
  });
});

describe('The key metrics row', () => {
  const at = (hour) => `2026-12-30T${hour}:00:00Z`;
  const requests = () => fetch.mock.calls.map(([input]) => String(input));
  const go = (hash) => act(async () => {
    window.location.hash = hash;
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  });
  const metric = (label) => within(screen.getByRole('group', { name: 'Key metrics' }))
    .getByText(label).closest('a');
  const valueOf = (label) => metric(label).querySelector('.af-metric-value').textContent;
  const progress = (id, done = [], percent = 0) => ({
    [`GET /api/scopetarget/${id}/progress`]: {
      target_id: id,
      percent,
      lessons: [{ path: 'x', state: 'open', steps: done.map((key) => ({ key, state: 'done' })) }],
    },
  });

  test('targets picked counts the targets that exist, not the domains that could be picked', async () => {
    const child = (id, type, parent) => ({ id, type, scope_target: `${id}.northwind.example`, parent_id: parent, active: false });
    const answers = {
      'GET /api/scopetarget/c-1/child-targets': { items: [{ id: null, label: 'a.example' }, { id: null, label: 'b.example' }] },
      'GET /api/scopetarget/c-1/wildcard-candidates': { run: null, counts: { theirs: 0 }, items: [{ domain: 'a.example' }] },
      ...progress('c-1'),
    };
    await renderApp([company('c-1', 'Northwind', true)], '#/company/wildcard-workflow', answers);
    await waitFor(() => expect(metric('Targets picked')).toHaveTextContent(/from lesson/));
    expect(valueOf('Targets picked')).toBe('-');
    cleanup();

    await renderApp([
      company('c-1', 'Northwind', true),
      child('w-1', 'Wildcard', 'c-1'),
      child('u-1', 'URL', 'c-1'),
      child('u-2', 'URL', 'c-1'),
      child('u-3', 'URL', 'other'),
    ], '#/company/wildcard-workflow', answers);
    await waitFor(() => expect(valueOf('Targets picked')).toBe('3'));
    expect(metric('Targets picked')).toHaveTextContent('1 wildcard, 2 URLs');
    expect(metric('Targets picked')).toHaveAttribute('aria-current', 'true');
  });

  test.each(['running', 'cancelled'])('a second port scan that is %s keeps the number of the last one', async (status) => {
    const older = { scan_id: 'ip-1', status: 'success', live_web_servers_found: 186, created_at: at('10') };
    const newer = { scan_id: 'ip-2', status, live_web_servers_found: 0, created_at: at('12') };
    await renderApp([company('c-1', 'Northwind', true)], '#/company/live-web-servers', {
      'GET /api/scopetarget/c-1/scans/ip-port': { scans: [newer, older] },
      'GET /api/ip-port-scan/status/ip-2': { status: 200, body: newer },
      'GET /api/consolidated-network-ranges/c-1': { network_ranges: [{ cidr_block: '192.0.2.0/24' }], count: 1 },
      ...progress('c-1'),
    });
    await waitFor(() => expect(valueOf('Live web servers')).toBe('186'));
    const card = document.querySelector('[data-card="company/live-web-servers/pipeline"]');
    if (status === 'running') {
      expect(metric('Live web servers')).toHaveTextContent('IP/Port scan is running');
      expect(card).toHaveTextContent('Results appear when it finishes');
    } else {
      expect(metric('Live web servers')).not.toHaveTextContent(/running/);
      expect(card).toHaveTextContent('186 live web servers');
      expect(card).toHaveTextContent('Run IP/Port scan again first: the newest scan has no live web servers.');
    }
    await click(within(card).getAllByRole('button', { name: 'Results' })[0]);
    expect(await screen.findByText(/^The newest run (is running|was cancelled)\. These are the results/)).toBeInTheDocument();
    expect(requests().some((path) => path.includes('/ip-1'))).toBe(true);
  });

  test('a second Amass Intel run keeps the ranges of the last one', async () => {
    const older = { scan_id: 'a-1', status: 'success', created_at: at('10') };
    const newer = { scan_id: 'a-2', status: 'running', created_at: at('12') };
    await renderApp([company('c-1', 'Northwind', true)], '#/company/network-ranges', {
      'GET /api/scopetarget/c-1/scans/amass-intel': [newer, older],
      'GET /api/amass-intel/status/a-2': { status: 200, body: newer },
      'GET /api/amass-intel/a-1/networks': [{ cidr_block: '192.0.2.0/24' }, { cidr_block: '198.51.100.0/24' }],
      'GET /api/amass-intel/a-2/networks': [],
      'GET /api/consolidated-network-ranges/c-1': { network_ranges: [], count: 0 },
      ...progress('c-1'),
    });
    await waitFor(() => expect(valueOf('Network ranges')).toBe('2'));
    expect(metric('Network ranges')).toHaveTextContent('Amass Intel is running');
    expect(requests().filter((path) => path === '/api/amass-intel/a-1/networks')).toHaveLength(1);
  });

  test('a consolidated list is 0 only after Consolidate, and "-" before it', async () => {
    const answers = {
      'GET /api/consolidated-subdomains/w-1': { subdomains: [], count: 0 },
      ...progress('w-1'),
    };
    await renderApp([wildcard('w-1', '*.northwind.example', true)], '#/wildcard/overview', answers);
    await waitFor(() => expect(metric('Subdomains')).toHaveTextContent('from lesson 1'));
    expect(valueOf('Subdomains')).toBe('-');
    cleanup();

    await renderApp([wildcard('w-1', '*.northwind.example', true)], '#/wildcard/overview', {
      ...answers,
      ...progress('w-1', ['wildcard/consolidate-round-1/consolidate'], 10),
    });
    await waitFor(() => expect(valueOf('Subdomains')).toBe('0'));
  });

  test('an attack tool that runs again keeps its findings, also after a reload', async () => {
    const status = (scan) => ({ eligible: 1, total: 1, scan });
    await renderApp([url('u-1', 'https://shop.northwind.example', true)], '#/url/xss', {
      'GET /api/xss/u-1/dalfox/status': status({ id: 'r-2', status: 'running', finding_count: 0, created_at: at('12') }),
      'GET /api/xss/u-1/dalfox/runs': {
        tool: 'dalfox',
        runs: [
          { id: 'r-2', status: 'running', finding_count: 0, created_at: at('12') },
          { id: 'r-1', status: 'success', finding_count: 4, created_at: at('10') },
        ],
      },
      ...progress('u-1'),
    });
    await waitFor(() => expect(valueOf('Findings')).toBe('4'));
    expect(metric('Findings')).toHaveAttribute('aria-current', 'true');
    expect(metric('Findings')).toHaveTextContent('Dalfox is running');
    expect(requests().filter((path) => path === '/api/xss/u-1/dalfox/runs')).toHaveLength(1);
  });

  test('an attack tool that ends while its older runs are asked for shows the new findings', async () => {
    const runs = deferred();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    onTestFinished(() => { vi.useRealTimers(); });
    const pass = (seconds) => act(async () => { await vi.advanceTimersByTimeAsync(seconds * 1000); });
    const status = (scanStatus, findings) => ({
      eligible: 1,
      total: 1,
      scan: { id: 'r-2', status: scanStatus, finding_count: findings, created_at: at('12') },
    });
    let answer = status('running', 0);
    await renderApp([url('u-1', 'https://shop.northwind.example', true)], '#/url/xss', {
      'GET /api/xss/u-1/dalfox/status': () => answer,
      'GET /api/xss/u-1/dalfox/runs': () => runs.promise,
      ...progress('u-1'),
    });
    await pass(1);
    expect(valueOf('Findings')).toBe('-');
    expect(metric('Findings')).toHaveTextContent('Dalfox is running');
    answer = status('success', 7);
    await pass(4);
    runs.resolve({ runs: [{ id: 'r-1', status: 'success', finding_count: 4, created_at: at('10') }] });
    await pass(1);
    expect(valueOf('Findings')).toBe('7');
    expect(metric('Findings')).not.toHaveTextContent('running');
  });

  test('is on every lesson and the Overview, but not outside the workspace', async () => {
    await renderApp([url('u-1', 'https://shop.northwind.example', true)], '#/url/overview', progress('u-1'));
    expect(await screen.findByRole('group', { name: 'Key metrics' })).toBeInTheDocument();
    await go('#/url/authentication');
    expect(screen.getByRole('group', { name: 'Key metrics' })).toBeInTheDocument();
    await go('#/targets');
    expect(screen.queryByRole('group', { name: 'Key metrics' })).toBeNull();
  });
});

describe('Testing by hand has its own cards', () => {
  const metric = (value, parts) => ({ value, available: true, parts });
  const step = (key) => ({ key, type: 'hand', state: 'done', at: '2026-01-05T10:00:00Z' });
  const answers = {
    'GET /api/flow-metrics/t-a': {
      endpoints: metric(12, { total: 59 }),
      flows: metric(4, {}),
      built_flows: metric(2, { steps: 9, runs: 3 }),
      versions: metric(5, { total: 11, sent: 7, recorded: 164 }),
    },
    'GET /api/scopetarget/t-a/progress': {
      target_id: 't-a',
      percent: 10,
      lessons: [
        { path: 'starting-point', state: 'open', steps: [step('url/starting-point/replay-requests')] },
        { path: 'request-flows', state: 'open', steps: [step('url/request-flows/flow-builder')] },
      ],
    },
  };
  const cardKeys = () => [...document.querySelectorAll('[data-card]')].map((el) => el.getAttribute('data-card'));

  test('Replay requests is between Manual crawling and the probe, and opens the requests', async () => {
    await renderApp([A], '#/url/starting-point', answers);
    expect(await screen.findByText(/164 Recorded . 5 Edits . 7 Sent/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(cardKeys()).toEqual([
      'url/starting-point/manual-crawl', 'url/starting-point/replay-requests', 'url/starting-point/waf-probe',
    ]);
    await click(screen.getByRole('button', { name: 'Open requests' }));
    expect(await screen.findByRole('dialog', { name: /Replay requests/ }, { timeout: 8000 })).toBeInTheDocument();
  });

  test('Flow builder is the second card of HTTP request flows, and opens the builder', async () => {
    await renderApp([A], '#/url/request-flows', answers);
    expect(await screen.findByText(/2 Built flows . 9 Steps . 3 Runs/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(cardKeys()).toEqual(['url/request-flows/flow-detection', 'url/request-flows/flow-builder']);
    await click(screen.getByRole('button', { name: 'Open builder' }));
    expect(await screen.findByRole('dialog', { name: /flow builder/i }, { timeout: 8000 })).toBeInTheDocument();
  });
});

describe('Hosts that no tool requests yet', () => {
  const target = url('t-w', 'https://app.example.com', true);
  const waiting = (count) => ({
    hosts: count ? [{ host: 'api.example.com', state: 'waiting', in_scope: false, same_domain: true, found_by: ['katana'] }] : [],
    waiting_count: count, boundary: { host: 'app.example.com', domain: 'example.com' },
  });
  const foundReads = () => fetch.mock.calls.filter(([input]) => String(input).endsWith('/manual-crawl/hosts/t-w?found=1')).length;

  test('the manual crawling card names them and opens their list', async () => {
    let count = 3;
    await renderApp([target], '#/url/starting-point', { 'GET /api/manual-crawl/hosts/t-w': () => waiting(count) });
    expect(await screen.findByText('3 hosts found that no tool requests yet', {}, { timeout: 4000 })).toBeInTheDocument();
    expect(foundReads()).toBe(1);
    await click(screen.getByRole('button', { name: 'Review hosts' }));
    const dialog = await screen.findByRole('dialog', {}, { timeout: 4000 });
    expect(await within(dialog).findByRole('heading', { name: /^Found, not in scope yet/ })).toBeInTheDocument();
    count = 0;
    await click(within(dialog).getAllByRole('button', { name: 'Close' })[0]);
    await waitFor(() => expect(screen.queryByText(/that no tool requests yet/)).toBeNull());
  });

  test('a finished consolidation asks again, and its card shows the same line', async () => {
    let count = 0;
    await renderApp([target], '#/url/endpoints', {
      'GET /api/manual-crawl/hosts/t-w': () => waiting(count),
      'POST /api/consolidated-endpoints/t-w/consolidate': { scan_id: 'c-1' },
      'GET /api/consolidated-endpoints/t-w/status/c-1': () => {
        count = 1;
        return { body: { status: 'success', endpoint_count: 5 }, status: 200 };
      },
    });
    const start = await screen.findByRole('button', { name: /^Consolidate/ }, { timeout: 4000 });
    expect(screen.queryByText(/that no tool requests yet/)).toBeNull();
    await click(start);
    expect(await screen.findByText('1 host found that no tool requests yet', {}, { timeout: 4000 })).toBeInTheDocument();
    expect(foundReads()).toBe(2);
  });

  test('a recording that ended asks again, and the poll in between does not', async () => {
    let live = true;
    let count = 0;
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    onTestFinished(() => { vi.useRealTimers(); });
    const pass = (seconds) => act(async () => { await vi.advanceTimersByTimeAsync(seconds * 1000); });
    await renderApp([target], '#/url/starting-point', {
      'GET /api/manual-crawl/hosts/t-w': () => waiting(count),
      'GET /api/manual-crawl/sessions/t-w': () => ({ status: 200, body: [{ id: 's-1', is_live: live }] }),
    });
    await pass(31);
    expect(foundReads()).toBe(1);
    live = false;
    count = 2;
    await pass(15);
    await pass(4);
    expect(foundReads()).toBe(2);
    expect(screen.getByText('2 hosts found that no tool requests yet')).toBeInTheDocument();
  });

  test('a refused whole domain is explained at its checkbox, and goes away with the choice', async () => {
    const refusal = 'app.hosting.example has no domain of its own to include. Allow single hosts instead.';
    await renderApp([A], '#/', {
      'POST /api/scopetarget/add': { status: 400, body: refusal, headers: { 'content-type': 'text/plain', 'Content-Type': 'text/plain' } },
    });
    await click(screen.getAllByRole('button', { name: 'Add scope target' })[0]);
    const dialog = await screen.findByRole('dialog', {}, { timeout: 4000 });
    await click(within(dialog).getByRole('radio', { name: /^URL/ }));
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'https://app.hosting.example' } });
    const box = within(dialog).getByRole('checkbox', { name: /^Include the whole domain/ });
    await click(box);
    await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
    await waitFor(() => expect(box).toHaveAccessibleDescription(refusal));
    await click(box);
    expect(within(dialog).queryByText(refusal)).toBeNull();
  });

  test('the whole domain is sent only for an address that has one', async () => {
    await renderApp([A]);
    const add = async (address) => {
      await click(screen.getAllByRole('button', { name: 'Add scope target' })[0]);
      const dialog = await screen.findByRole('dialog', {}, { timeout: 4000 });
      await click(within(dialog).getByRole('radio', { name: /^URL/ }));
      const field = within(dialog).getByRole('textbox');
      fireEvent.change(field, { target: { value: 'https://app.northwind.example' } });
      await click(within(dialog).getByRole('checkbox', { name: 'Include the whole domain northwind.example' }));
      fireEvent.change(field, { target: { value: address } });
      await click(within(dialog).getByRole('button', { name: 'Add scope target' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    };
    await add('https://app.northwind.example');
    await add('http://192.0.2.10:8080');
    const sent = writes.filter((w) => w.path === '/api/scopetarget/add').map((w) => [w.body.scope_target, w.body.whole_domain]);
    expect(sent).toEqual([['https://app.northwind.example', true], ['http://192.0.2.10:8080', undefined]]);
  });
});
