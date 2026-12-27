import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import RequestFlowChart from './RequestFlowChart';

const node = (id, path, extra = {}) => ({
  id, method: 'GET', path, url: `https://app.example.com${path}`, status_code: 200, ...extra,
});

// A login: the POST redirects, the page it leads to loads two requests, and one more comes later.
const NODES = [
  node('login', '/login', { method: 'POST', status_code: 302, is_root: true, has_body: true }),
  node('home', '/home'),
  node('me', '/api/me', { initiator: 'script' }),
  node('news', '/api/news', { initiator: 'script', url: 'https://cdn.example.com/api/news' }),
  node('ping', '/ping'),
];
const EDGES = [
  { from: 'login', to: 'home', kind: 'redirect' },
  { from: 'home', to: 'me', kind: 'initiator' },
  { from: 'home', to: 'news', kind: 'initiator' },
  { from: 'login', to: 'ping', kind: 'sequence' },
];

describe('RequestFlowChart', () => {
  let container;
  let root;

  beforeEach(() => {
    global.IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => { root.unmount(); });
    container.remove();
  });

  const draw = async (props) => {
    await act(async () => { root.render(<RequestFlowChart nodes={NODES} edges={EDGES} {...props} />); });
    return Array.from(container.querySelectorAll('.af-rq-step'));
  };
  const lines = (row) => Array.from(row.querySelectorAll('.af-gd')).map((el) => el.className.split('--')[1]);

  test('every request hangs on the line of the one that caused it, without a gap', async () => {
    const rows = await draw();
    expect(rows.map((row) => row.querySelector('.af-rq-mono').textContent))
      .toEqual(['/login', '/home', '/api/me', '/api/news', '/ping']);
    expect(rows.map(lines)).toEqual([[], ['t'], ['v', 't'], ['v', 'e'], ['e']]);
    expect(rows.map((row) => Boolean(row.querySelector('.af-gd-stem')))).toEqual([true, true, false, false, false]);
  });

  test('a row says why the request was sent, and only when the recording knows it', async () => {
    const rows = await draw();
    expect(rows[1].textContent).toContain('Redirect (302)');
    expect(rows[2].textContent).toContain('Loaded by a script');
    expect(rows[3].textContent).toContain('cdn.example.com');
    expect(rows[4].textContent).toBe('GET/ping200');
    expect(rows[4].title).toContain('does not say what caused it');
  });

  test('a run result stands where the recorded status was', async () => {
    const rows = await draw({
      nodes: NODES.map((n) => (n.id === 'ping' ? { ...n, run_state: { label: 'Not reached', tone: 'off' } } : n)),
    });
    expect(rows[4].textContent).toBe('GET/pingNot reached');
  });

  test('what is hidden or cannot be drawn is said, and a row can be picked with the keyboard', async () => {
    const onToggleShowAll = vi.fn();
    const onSelect = vi.fn();
    const rows = await draw({
      edges: [], hiddenCount: 3, redirectsPromised: true, onToggleShowAll, onSelect,
    });
    expect(container.textContent).toContain('3 page resources are hidden');
    expect(container.textContent).toContain('This flow has a redirect that is not drawn here');
    await act(async () => {
      Array.from(container.querySelectorAll('button')).find((b) => b.textContent === 'Show all').click();
    });
    expect(onToggleShowAll).toHaveBeenCalledTimes(1);
    await act(async () => { rows[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); });
    expect(onSelect).toHaveBeenCalledWith('home');
  });
});
