import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import ManageEndpointsModal from '../modals/ManageEndpointsModal';
import AttackVectorsModal from '../modals/AttackVectorsModal';
import { ArjunResultsModal } from '../modals/ArjunResultsModal';
import { CrawlerResultsTable } from '../modals/CrawlerResultsSheet';

const TARGET = { id: 't-1', type: 'URL', scope_target: 'https://app.example.com' };
const NAMES = ['app.example.com', 'api.example.com', 'new.example.com'];
const endpoints = NAMES.map((domain, i) => ({
  id: `e-${i}`, endpoint_id: `e-${i}`, vector_id: `e-${i}`, method: 'GET', url: `https://${domain}/start`, endpoint_url: `https://${domain}/start`,
  domain, path: '/start', is_direct: i === 0, insertion_point: 'query', parameters: [], parameter_name: `p${i}`, status_codes: [200], validation_status: 'valid',
}));

let hostsAnswer;
let urls;
beforeEach(() => {
  localStorage.clear();
  urls = [];
  // The third host is not in the answer, so nothing is said about it.
  hostsAnswer = { ok: true, json: async () => ({ hosts: [{ host: NAMES[0], in_scope: true }, { host: NAMES[1], in_scope: false }] }) };
  global.fetch = vi.fn(async (input) => {
    const url = String(input);
    urls.push(url);
    if (url.startsWith('/api/manual-crawl/hosts/')) return hostsAnswer;
    const body = url.startsWith('/api/attack-vectors/') ? { vectors: endpoints, counts: {} } : endpoints;
    return { ok: true, status: 200, json: async () => structuredClone(body), text: async () => '' };
  });
});

const LISTS = [
  ['endpoints', <ManageEndpointsModal show onHide={() => {}} scopeTargetId="t-1" />],
  ['what a crawler found', <CrawlerResultsTable show activeTarget={TARGET} tool="katana" />],
  ['parameters', <ArjunResultsModal show handleClose={() => {}} activeTarget={TARGET} mostRecentArjunScan={{ scan_id: 's-1', status: 'success' }} />],
  ['vectors', <AttackVectorsModal show handleClose={() => {}} activeTarget={TARGET} />],
];

test.each(LISTS)('the list of %s marks a host that is not in scope, with one request', async (_, list) => {
  render(list);
  const tag = await screen.findByText('Not in scope');
  expect(tag.closest('tr')).toHaveTextContent('api.example.com');
  expect(within(tag.closest('table')).getAllByText('Not in scope')).toHaveLength(1);
  expect(urls.filter((url) => url.startsWith('/api/manual-crawl/hosts/'))).toEqual(['/api/manual-crawl/hosts/t-1?found=1']);
});

test('without an answer about the hosts the list stays as it is', async () => {
  hostsAnswer = { ok: false, status: 500 };
  render(LISTS[0][1]);
  await waitFor(() => expect(screen.getAllByText(/example\.com/).length).toBeGreaterThan(2));
  expect(screen.queryByText('Not in scope')).toBeNull();
});
