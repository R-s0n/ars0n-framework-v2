import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import ManualCrawlResultsModal from './ManualCrawlResultsModal';

const ID = 't-1';
const host = (name, state, more) => ({
  host: name, state, in_scope: ['own', 'visited', 'allowed', 'whole_domain', 'rule'].includes(state), requests: 0, endpoints: 0,
  decided: false, same_domain: true, is_direct: state === 'own', pages_opened: 0, ...more,
});
const HOSTS = [
  host('app.example.com', 'own', { requests: 40 }),
  host('shop.example.com', 'visited', { requests: 9, pages_opened: 2 }),
  host('old.example.com', 'off', { decided: true }),
  host('login.example.net', 'sign_in', { decided: true, same_domain: false, auth_host: true }),
  host('api.example.com', 'waiting', { found_by: ['katana', 'linkfinder'], example: 'https://api.example.com/v1/users' }),
  host('img.example.com', 'waiting', { requests: 3 }),
  host('fonts.example.org', 'waiting', { same_domain: false, found_by: ['extension'] }),
];

let list;
let posts;
let urls;
let onPost;

const answer = (status, body) => ({ ok: status < 300, status, json: async () => structuredClone(body), text: async () => JSON.stringify(body) });

beforeEach(() => {
  localStorage.clear();
  posts = [];
  urls = [];
  list = { hosts: HOSTS, scope: 'app.example.com, shop.example.com', boundary: { host: 'app.example.com', domain: 'example.com', whole_domain: false, rules_decide: false } };
  onPost = (body) => answer(200, { hosts: body.hosts.map((name) => ({ host: name, state: 'allowed', in_scope: body.in_scope === true })) });
  global.fetch = vi.fn(async (input, init) => {
    const url = String(input);
    urls.push(url);
    if (init?.method === 'POST' && url.startsWith(`/api/manual-crawl/hosts/${ID}`)) {
      const body = JSON.parse(init.body);
      posts.push([url.replace(`/api/manual-crawl/hosts/${ID}`, ''), body]);
      return onPost(body);
    }
    if (url.startsWith('/api/manual-crawl/hosts/')) return answer(200, list);
    if (url.startsWith('/api/scope-rules/')) return answer(200, { rules: [], inherited_rules: [], target_boundary: list.boundary });
    if (url.includes('/captures/')) {
      return answer(200, ['app', 'img'].map((name) => ({
        id: name, url: `https://${name}.example.com/start`, endpoint: '/start', method: 'GET', status_code: 200, is_direct: name === 'app', timestamp: '2026-01-02T03:04:05Z',
      })));
    }
    return answer(200, []);
  });
});

const show = async (initialTab = 'hosts') => {
  render(<ManualCrawlResultsModal show onHide={() => {}} scopeTargetId={ID} initialTab={initialTab} />);
  if (initialTab === 'hosts') await screen.findByRole('heading', { name: /^Found, not in scope yet/ });
};
const rowOf = (name) => screen.getAllByText(name).map((el) => el.closest('tr')).find(Boolean);
const menu = async (name, item) => {
  fireEvent.click(within(rowOf(name)).getByRole('button', { name: /^Actions for/ }));
  fireEvent.click(await screen.findByRole('menuitem', { name: item }));
};

test('the found hosts are read when the tab opens, not before', async () => {
  await show('endpoints');
  await screen.findByRole('tab', { name: /Hosts/ });
  await waitFor(() => expect(urls).toContain(`/api/manual-crawl/hosts/${ID}`));
  expect(urls.filter((url) => url.includes('found=1'))).toEqual([]);
  fireEvent.click(screen.getByRole('tab', { name: /Hosts/ }));
  await screen.findByRole('heading', { name: 'Found, not in scope yet (2)' });
  expect(urls.filter((url) => url.includes('found=1'))).toHaveLength(1);
});

test('an endpoint on a host that is not in scope is marked', async () => {
  await show('endpoints');
  await screen.findByText('Not in scope');
  expect(within(rowOf('img.example.com/start')).getByText('Not in scope')).toBeInTheDocument();
  expect(screen.getAllByText('Not in scope')).toHaveLength(1);
});

test('hosts to decide about come first, with where they were found, and other sites are folded', async () => {
  await show();
  expect(rowOf('api.example.com')).toHaveTextContent('Katana, LinkFinder');
  expect(rowOf('api.example.com')).toHaveTextContent('https://api.example.com/v1/users');
  expect(rowOf('img.example.com')).toHaveTextContent('Loaded while recording');
  for (const [name, state] of [
    ['app.example.com', 'Your target'], ['shop.example.com', 'You opened it'], ['old.example.com', 'Off'],
    ['login.example.net', 'Sign-in only'], ['fonts.example.org', 'Not in scope yet'],
  ]) expect(rowOf(name)).toHaveTextContent(state);
  const folded = screen.getByText('Hosts of other sites (1)').closest('details');
  expect(folded).not.toHaveAttribute('open');
  expect(folded).toContainElement(rowOf('fonts.example.org'));
  expect(rowOf('api.example.com').compareDocumentPosition(rowOf('app.example.com')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test('one host is allowed with one click, and that can be undone', async () => {
  await show();
  fireEvent.click(screen.getByRole('button', { name: 'Allow api.example.com' }));
  expect(await screen.findByText(/api\.example\.com is in scope now\./)).toBeInTheDocument();
  fireEvent.click(await screen.findByRole('button', { name: 'Undo' }));
  await screen.findByText(/api\.example\.com is back to what it was before you decided\./);
  expect(posts).toEqual([
    ['', { hosts: ['api.example.com'], in_scope: true }],
    ['', { hosts: ['api.example.com'], clear: true }],
  ]);
});

test.each([
  ['Allow', { in_scope: true }],
  ['Sign-in only', { in_scope: false, auth_host: true }],
  ['Exclude', { in_scope: false, auth_host: false }],
])('%s works for several hosts at once', async (label, sent) => {
  await show();
  fireEvent.click(screen.getByRole('checkbox', { name: 'Select api.example.com' }));
  fireEvent.click(screen.getByRole('checkbox', { name: 'Select img.example.com' }));
  fireEvent.click(screen.getByRole('button', { name: label }));
  await waitFor(() => expect(posts).toEqual([['', { hosts: ['api.example.com', 'img.example.com'], ...sent }]]));
  await waitFor(() => expect(screen.getByRole('checkbox', { name: 'Select api.example.com' })).not.toBeChecked());
});

test('a host that stays out after Allow says why', async () => {
  onPost = (body) => {
    list = { ...list, hosts: list.hosts.map((h) => (h.host === 'api.example.com' ? { ...h, state: 'denied', decided: true } : h)) };
    return answer(200, { hosts: body.hosts.map((name) => ({ host: name, state: 'denied', in_scope: false, reason: 'a scope rule keeps it out: DENY *.example.com' })) });
  };
  await show();
  fireEvent.click(screen.getByRole('button', { name: 'Allow api.example.com' }));
  expect(await screen.findByText('Still not in scope, because a scope rule keeps it out: DENY *.example.com.')).toBeInTheDocument();
  expect(rowOf('api.example.com')).toHaveTextContent('Denied by a rule');
});

test('a decision can be taken back, the target itself has none, and a refusal is shown', async () => {
  await show();
  await menu('old.example.com', 'Undo my choice');
  await waitFor(() => expect(posts).toEqual([['', { hosts: ['old.example.com'], clear: true }]]));
  fireEvent.click(within(rowOf('app.example.com')).getByRole('button', { name: /^Actions for/ }));
  expect(screen.queryByRole('menuitem', { name: 'Exclude' })).toBeNull();
  expect(screen.queryByRole('menuitem', { name: 'Add as URL target' })).toBeNull();
  fireEvent.keyDown(document.activeElement, { key: 'Escape' });
  onPost = () => answer(403, { message: 'You can only view this target.' });
  await waitFor(() => expect(screen.getByRole('button', { name: 'Allow img.example.com' })).toBeEnabled());
  fireEvent.click(screen.getByRole('button', { name: 'Allow img.example.com' }));
  expect(await screen.findByText('You can only view this target.')).toBeInTheDocument();
});

test('adding a host as a target does not allow it here, and a refused one says why', async () => {
  onPost = () => answer(200, { created: [], created_count: 0, skipped: [], failed: { 'old.example.com': 'It is excluded: a scope rule keeps it out: DENY old.example.com.' } });
  await show();
  await menu('old.example.com', 'Add as URL target');
  expect(await screen.findByText(/old\.example\.com was not added\. It is excluded/)).toBeInTheDocument();
  expect(posts).toEqual([['/promote', { hosts: ['old.example.com'] }]]);
});

test('while allow rules decide, the list says so and does not offer to allow a host', async () => {
  list = {
    ...list,
    boundary: { ...list.boundary, rules_decide: true },
    hosts: [host('app.example.com', 'rule', { is_direct: true }), host('api.example.com', 'outside_rules')],
  };
  render(<ManualCrawlResultsModal show onHide={() => {}} scopeTargetId={ID} initialTab="hosts" />);
  expect(await screen.findByText(/Your allow rules decide what is in scope/)).toBeInTheDocument();
  expect(rowOf('api.example.com')).toHaveTextContent('Not covered by your allow rules');
  expect(rowOf('app.example.com')).toHaveTextContent('By a rule');
  expect(screen.queryByRole('heading', { name: /^Found, not in scope yet/ })).toBeNull();
  fireEvent.click(within(rowOf('api.example.com')).getByRole('button', { name: /^Actions for/ }));
  expect(screen.queryByRole('menuitem', { name: 'Allow' })).toBeNull();
  expect(screen.getByRole('menuitem', { name: 'Exclude' })).toBeInTheDocument();
});

test('a scope that cannot be read is an error with a way to try again', async () => {
  const good = global.fetch.getMockImplementation();
  let broken = true;
  global.fetch.mockImplementation((url, init) => (broken && String(url).startsWith('/api/manual-crawl/hosts/')
    ? Promise.resolve(answer(500, { error: 'scope_unreadable', message: 'The scope of this target could not be read.' })) : good(url, init)));
  render(<ManualCrawlResultsModal show onHide={() => {}} scopeTargetId={ID} initialTab="hosts" />);
  expect(await screen.findByText('The scope of this target could not be read.')).toBeInTheDocument();
  broken = false;
  fireEvent.click(screen.getByRole('button', { name: /try again|retry/i }));
  expect(await screen.findByRole('heading', { name: 'Found, not in scope yet (2)' })).toBeInTheDocument();
});
