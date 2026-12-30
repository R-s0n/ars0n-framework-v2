import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within, cleanup } from '@testing-library/react';
import NestedWorkflowStepBody from './NestedWorkflowStepBody';
import {
  addressesOf, compareIp, countLabels, pictureSrc, sortServers, splitIp, topTags, VIEW_KEY,
} from './serverPickerHelpers';

const LOGIN = { id: 'login', label: 'Sign-in page', text: 'Someone can log in here.', points: 25, rare: false, counted: true };
const HIDDEN = { id: 'hidden', label: 'Hidden server', text: 'Answers 404 to its IP address.', points: 25, rare: true, counted: false };
const GATE = { id: 'gateway', label: 'NetScaler gateway', text: 'The page names its product.', points: 15, rare: true, counted: false };
const CISCO = { id: 'gateway', label: 'Cisco gateway', text: 'The page names its product.', points: 15, rare: true, counted: false };
const CERT = { id: 'mismatch', label: 'Mismatched certificate', text: 'You asked for an IP address.', points: 15, rare: false, counted: true };

const server = (last, extra = {}) => ({
  name: `https://203.0.113.${last}`,
  item_key: `https://203.0.113.${last}`,
  target_id: null,
  linked: false,
  status: 'not_added',
  counts: {},
  server: {
    url: `https://203.0.113.${last}`,
    ip: `203.0.113.${last}`,
    name: `vpn-${last}.northwind.example`,
    own_name: true,
    names: [{ name: `vpn-${last}.northwind.example`, source: 'reverse_dns', leads_here: true, leads_to: [`203.0.113.${last}`] }],
    status: 200,
    title: '',
    by_name: null,
    sign_in_host: '',
    test_url: `https://vpn-${last}.northwind.example`,
    ask_for: '',
    image: `/api/target-urls/s${last}/screenshot`,
    clues: [LOGIN, CISCO],
    points: 60,
    other_points: 20,
    ...extra,
  },
});

const ITEMS = [
  server(26),
  server(123, {
    name: 'portal.northwind.example', title: 'NetScaler AAA', clues: [LOGIN, GATE, CERT], points: 97, other_points: 42,
    test_url: 'https://portal.northwind.example', sign_in_host: 'login.northwind.example',
  }),
  server(27, {
    name: 'vpn-health.northwind.example', own_name: false, status: 404, image: '',
    names: [{ name: 'vpn-health.northwind.example', source: 'certificate', leads_here: false, leads_to: ['198.51.100.10'] }],
    by_name: { name: 'vpn-health.northwind.example', status: 200, title: 'Sign in' },
    clues: [LOGIN, HIDDEN, CISCO], points: 70, other_points: -10,
    test_url: 'https://203.0.113.27', ask_for: 'vpn-health.northwind.example',
  }),
  server(141),
];

const WS = {
  activeTarget: { id: 'c1', type: 'Company', scope_target: 'Northwind Group' },
  scopeTargets: [],
  hrefForSection: (id) => `#/company/${id}`,
};

function open(items = ITEMS, ws = {}, answer = { created: ['u1'], reused: [], items: [] }) {
  const calls = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, opts) => {
    if (opts?.method === 'POST') calls.push(JSON.parse(opts.body));
    return { ok: true, json: async () => (opts?.method === 'POST' ? answer : { items }) };
  });
  render(<NestedWorkflowStepBody childType="URL" sectionId="url-workflow" ws={{ ...WS, ...ws }} />);
  return calls;
}

const rows = () => within(screen.getByRole('list', { name: 'Servers' })).getAllByRole('listitem');
const lastParts = () => rows().map((r) => r.querySelector('.af-pick-ip b').textContent);
const panel = () => screen.getByRole('region', { name: 'Selected server' });

beforeEach(() => window.localStorage.clear());
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('server picker helpers', () => {
  it('splits an IP address before its last part', () => {
    expect(splitIp('203.0.113.123')).toEqual(['203.0.113.', '123']);
    expect(splitIp('2001:db8::1f')).toEqual(['2001:db8::', '1f']);
  });

  it('compares IP addresses by number, and puts a missing one last', () => {
    expect(['203.0.113.123', '', '2001:db8::2', '203.0.113.27', '2001:db8::1'].sort(compareIp))
      .toEqual(['203.0.113.27', '203.0.113.123', '2001:db8::1', '2001:db8::2', '']);
  });

  it('puts servers that were never looked at after the ones with points', () => {
    const unknown = { name: 'https://203.0.113.9', status: 'not_added' };
    expect(sortServers([unknown, ...ITEMS], 'clues').map((r) => r.name.split('.').pop())).toEqual(['123', '27', '26', '141', '9']);
  });

  it('marks a rare clue only when at most half of the servers have it', () => {
    const counts = countLabels(ITEMS);
    const strong = (item) => topTags(item, counts, ITEMS.length).filter((t) => t.strong).map((t) => t.label);
    expect(strong(ITEMS[1])).toEqual(['NetScaler gateway']);
    expect(strong(ITEMS[2])).toEqual(['Hidden server']);
    expect(strong(ITEMS[0])).toEqual([]);
    expect(topTags(ITEMS[2], counts, ITEMS.length).map((t) => t.label)).toEqual(['Hidden server', 'Sign-in page', 'Cisco gateway']);
  });

  it('asks for a picture under the path the browser uses', () => {
    expect(pictureSrc({ image: '/api/target-urls/x/screenshot' })).toBe('/api/api/target-urls/x/screenshot');
    expect(pictureSrc({ image: '' })).toBe('');
  });

  it('says for every address where it comes from and where it leads', () => {
    expect(addressesOf(ITEMS[2])).toEqual([
      { value: '203.0.113.27', note: 'The address it was found by.' },
      { value: 'vpn-health.northwind.example', note: 'On its certificate. Leads to 198.51.100.10.', own: false },
    ]);
    expect(addressesOf(ITEMS[0])[0]).toEqual({
      value: 'vpn-26.northwind.example', note: 'Its own name in DNS. Leads exactly here.', own: true,
    });
  });
});

describe('server picker', () => {
  it('lists the servers with the most points first and explains the first one', async () => {
    open();
    await screen.findByRole('list', { name: 'Servers' });
    expect(lastParts()).toEqual(['123', '27', '26', '141']);
    expect(within(rows()[1]).getByText('from its certificate')).toBeInTheDocument();
    expect(within(rows()[0]).queryByText('from its certificate')).toBeNull();

    expect(within(panel()).getByRole('heading', { name: 'portal.northwind.example' })).toBeInTheDocument();
    expect(panel()).toHaveTextContent('97 points');
    expect(panel()).toHaveTextContent('NetScaler gatewayThe page names its product.+15');
    expect(panel()).toHaveTextContent(/Smaller signs.*\+42/);
    expect(panel()).toHaveTextContent('Tests go to https://portal.northwind.example');
    expect(panel()).toHaveTextContent('login.northwind.exampleAnother host.');
    expect(within(panel()).getByRole('link', { name: 'Open it in the browser' })).toHaveAttribute('href', 'https://portal.northwind.example');

    fireEvent.click(within(rows()[1]).getByRole('button', { pressed: false }));
    expect(panel()).toHaveTextContent('203.0.113.27, answers 404, 200 when asked for vpn-health.northwind.example');
    expect(panel()).toHaveTextContent(/Sign-in service in front.*-10/);
    expect(panel()).toHaveTextContent('Tests go to https://203.0.113.27, asking for vpn-health.northwind.example');
    expect(within(panel()).getByText('No picture')).toBeInTheDocument();
  });

  it('makes only the rare tags red', async () => {
    open();
    await screen.findByRole('list', { name: 'Servers' });
    const red = [...document.querySelectorAll('.af-pick-tag.is-strong')].map((el) => el.textContent);
    expect(red).toEqual(['NetScaler gateway', 'Hidden server']);
    expect(screen.getAllByText('Cisco gateway').length).toBeGreaterThan(2);
  });

  it('switches to pictures, remembers it, and goes back to the reasons of one server', async () => {
    open();
    fireEvent.click(await screen.findByRole('radio', { name: 'Picture view' }));
    expect(screen.queryByRole('region', { name: 'Selected server' })).toBeNull();
    expect(rows()).toHaveLength(4);
    expect(document.querySelector('.af-pick-card img')).toHaveAttribute('src', '/api/api/target-urls/s123/screenshot');
    expect(window.localStorage.getItem(VIEW_KEY)).toBe('pictures');

    cleanup();
    open();
    expect(await screen.findByRole('radio', { name: 'Picture view' })).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(screen.getByRole('button', { name: 'Details of https://203.0.113.26' }));
    expect(within(panel()).getByRole('heading', { name: 'vpn-26.northwind.example' })).toBeInTheDocument();
    expect(panel()).toHaveFocus();
    expect(window.localStorage.getItem(VIEW_KEY)).toBe('pictures');
  });

  it('works without storage', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('blocked'); });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('blocked'); });
    open();
    fireEvent.click(await screen.findByRole('radio', { name: 'Picture view' }));
    expect(screen.getByRole('radio', { name: 'Picture view' })).toHaveAttribute('aria-checked', 'true');
  });

  it('shows a calm placeholder when a picture does not load', async () => {
    open([server(26)]);
    await screen.findByRole('list', { name: 'Servers' });
    fireEvent.error(document.querySelector('.af-pick-panel img'));
    expect(within(panel()).getByText('No picture')).toBeInTheDocument();
  });

  it('finds a server by the last part of its IP address and by a clue', async () => {
    open();
    const box = await screen.findByRole('searchbox');
    fireEvent.change(box, { target: { value: '.27' } });
    expect(lastParts()).toEqual(['27']);
    fireEvent.change(box, { target: { value: 'netscaler' } });
    expect(lastParts()).toEqual(['123']);
    fireEvent.change(box, { target: { value: 'nothing-like-this' } });
    expect(screen.getByText('No server matches. Try fewer letters or another filter.')).toBeInTheDocument();
  });

  it('sorts by IP address as numbers, and filters by clue', async () => {
    open();
    fireEvent.change(await screen.findByLabelText('Sort'), { target: { value: 'ip' } });
    expect(lastParts()).toEqual(['26', '27', '123', '141']);
    fireEvent.change(screen.getByLabelText('Sort'), { target: { value: 'status' } });
    expect(lastParts()).toEqual(['26', '123', '141', '27']);

    fireEvent.click(screen.getByRole('tab', { name: 'Hidden server 1' }));
    expect(lastParts()).toEqual(['27']);
    fireEvent.click(screen.getByRole('tab', { name: 'Mismatched certificate 1' }));
    expect(lastParts()).toEqual(['123']);
  });

  it('leaves out a chip that would show nothing', async () => {
    open([server(26)]);
    expect(await screen.findByRole('tab', { name: 'Sign-in page 1' })).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Hidden server/ })).toBeNull();
  });

  it('adds the server by the address it was found with and opens it under its own name', async () => {
    const selectTarget = vi.fn();
    const posts = open(ITEMS, { selectTarget }, {
      created: ['u1'], reused: [], items: [{ id: 'u1', type: 'URL', scope_target: 'https://portal.northwind.example' }],
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Test this server' }));
    await waitFor(() => expect(selectTarget).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'u1', scope_target: 'https://portal.northwind.example' })));
    expect(posts).toEqual([{ type: 'URL', values: ['https://203.0.113.123'] }]);
  });

  it('keeps progress, and says Continue for a server that is a target already', async () => {
    const mine = {
      ...ITEMS[1], name: 'https://203.0.113.123', target_id: 'u1', linked: true, status: 'in_progress', percent: 42,
      next_lesson: { title: 'Consolidate endpoints' },
    };
    open([mine, ITEMS[0]]);
    await screen.findByRole('list', { name: 'Servers' });
    expect(rows()[0]).toHaveTextContent('42%Next: Consolidate endpoints');
    expect(within(panel()).getByRole('button', { name: 'Continue' })).toBeInTheDocument();
  });

  it('leaves one out from the panel, and several from the boxes', async () => {
    const setProgressMark = vi.fn(async () => {});
    open(ITEMS, { setProgressMark });
    fireEvent.click(await screen.findByRole('button', { name: 'Leave out' }));
    await waitFor(() => expect(setProgressMark).toHaveBeenCalledWith(
      { step: 'company/url-workflow', item: 'https://203.0.113.123', state: 'skipped' }));

    await waitFor(() => expect(screen.getByLabelText('Select https://203.0.113.26')).toBeInTheDocument());
    fireEvent.click(screen.getByLabelText('Select https://203.0.113.26'));
    fireEvent.click(screen.getByLabelText('Select https://203.0.113.141'));
    fireEvent.click(within(screen.getByText('2 selected').parentElement).getByRole('button', { name: 'Leave out' }));
    await waitFor(() => expect(setProgressMark).toHaveBeenCalledTimes(3));
  });

  it('brings a left out server back', async () => {
    const setProgressMark = vi.fn(async () => {});
    open([{ ...ITEMS[0], left_out: true }], { setProgressMark });
    fireEvent.click(within(await screen.findByRole('region', { name: 'Selected server' })).getByRole('button', { name: 'Bring back' }));
    await waitFor(() => expect(setProgressMark).toHaveBeenCalledWith(
      { step: 'company/url-workflow', item: 'https://203.0.113.26', state: '' }));
  });

  it('keeps the plain rows when nothing was captured, and says how to get more', async () => {
    open([{ name: 'https://203.0.113.26', target_id: null, status: 'not_added', counts: {} }]);
    expect(await screen.findByText('Live web server')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Capture metadata' })).toHaveAttribute('href', '#/company/live-web-servers');
    expect(screen.queryByRole('radio', { name: 'Picture view' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Start' })).toBeInTheDocument();
  });
});
