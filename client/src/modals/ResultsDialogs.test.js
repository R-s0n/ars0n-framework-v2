import React from 'react';
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react';
import AttackSurfaceVisualizationModal from './AttackSurfaceVisualizationModal';
import { CensysCompanyResultsModal } from './CensysCompanyResultsModal';
import ExploreAttackSurfaceModal from './ExploreAttackSurfaceModal';
import { HttpxResultsModal } from './httpxModals';
import LiveWebServersResultsModal from './LiveWebServersResultsModal';
import { AmassIntelResultsModal } from './amassIntelModals';
import { MetabigorCompanyResultsModal } from './MetabigorCompanyResultsModal';
import MetaDataModal from './MetaDataModal';
import VectorToolResultsModal from './VectorToolResultsModal';
import { WAFProbeResultsModal } from './WAFProbeResultsModal';
import ROIReport from '../components/ROIReport';

// The graph draws on a canvas, which jsdom does not have. The tests look at what it is given.
const graph = vi.hoisted(() => ({ props: null }));
vi.mock('react-force-graph-2d', () => ({ default: (props) => { graph.props = props; return null; } }));

const TARGET = { id: 't1', type: 'Company', scope_target: 'Example' };
const json = (body) => ({ ok: true, status: 200, json: async () => body, text: async () => '' });

// Answers by the end of the path. Everything else is an empty list.
const stubFetch = (answers = {}) => {
  global.fetch = vi.fn(async (url) => {
    const hit = Object.keys(answers).find((k) => String(url).split('?')[0].endsWith(k));
    return hit ? answers[hit] : json([]);
  });
};

beforeEach(() => {
  window.sessionStorage.clear();
  stubFetch();
});

const typeFilter = (value) => fireEvent.change(screen.getByRole('searchbox'), { target: { value } });

describe('Explore attack surface', () => {
  const assets = [
    { id: 'w1', asset_type: 'live_web_server', asset_identifier: 'https://dev.example', url: 'https://dev.example' },
    { id: 'w2', asset_type: 'live_web_server', asset_identifier: 'https://prod.example', url: 'https://prod.example' },
    { id: 'n1', asset_type: 'network_range', asset_identifier: '192.0.2.0/24', cidr_block: '192.0.2.0/24', asn_country: 'NL' },
    {
      id: 'f1', asset_type: 'fqdn', asset_identifier: 'a.example', fqdn: 'a.example', registrar: 'Gandi',
      ssl_issuer: "Let's Encrypt", ssl_expiry_date: '2020-01-01T00:00:00Z',
    },
    { id: 'f2', asset_type: 'fqdn', asset_identifier: 'b.example', fqdn: 'b.example', registrar: 'Namecheap' },
  ];

  test('the filter box narrows the rows and what Send to Burp sends', async () => {
    stubFetch({ '/api/attack-surface-assets/t1': json({ assets }) });
    render(<ExploreAttackSurfaceModal show handleClose={() => {}} activeTarget={TARGET} />);
    fireEvent.click(await screen.findByRole('tab', { name: /Live web servers/ }));
    await screen.findByText('https://prod.example');
    typeFilter('-prod');
    expect(screen.queryByText('https://prod.example')).toBeNull();
    expect(screen.getByRole('button', { name: 'Copy 1' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Send to Burp' }));
    await waitFor(() => {
      const call = global.fetch.mock.calls.find(([u]) => String(u).endsWith('/burpsuite/populate'));
      expect(JSON.parse(call[1].body)).toEqual({ urls: ['https://dev.example'], scope_target_id: 't1' });
    });
  });

  test('ranges show the country, and domains are found by registrar with the certificate day unchanged', async () => {
    stubFetch({ '/api/attack-surface-assets/t1': json({ assets }) });
    render(<ExploreAttackSurfaceModal show handleClose={() => {}} activeTarget={TARGET} />);
    fireEvent.click(await screen.findByRole('tab', { name: /Network ranges/ }));
    expect(await screen.findByText('NL')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Domain names/ }));
    expect(await screen.findByText(/^Expired, Jan 1, 2020/)).toBeInTheDocument();
    typeFilter('gandi');
    expect(screen.getByText('a.example')).toBeInTheDocument();
    expect(screen.queryByText('b.example')).toBeNull();
  });
});

test('httpx hands only the filtered rows to the URL populator', () => {
  const onPopulateBurp = vi.fn();
  const result = ['https://dev.example', 'https://prod.example'].map((url) => JSON.stringify({ url })).join('\n');
  render(
    <HttpxResultsModal
      showHttpxResultsModal
      handleCloseHttpxResultsModal={() => {}}
      httpxResults={{ result }}
      onPopulateBurp={onPopulateBurp}
    />
  );
  typeFilter('dev');
  fireEvent.click(screen.getByRole('button', { name: 'Send to URL populator' }));
  expect(onPopulateBurp).toHaveBeenCalledWith(['https://dev.example']);
});

describe('Live web servers, tab Metadata', () => {
  const open = async () => {
    render(
      <LiveWebServersResultsModal
        show onHide={() => {}} activeTarget={TARGET} mostRecentIPPortScan={{ scan_id: 's1' }}
        consolidatedNetworkRanges={[{ cidr_block: '192.0.2.0/24', scan_type: 'netblock' }]}
      />
    );
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith('/api/ip-port-scan/s1/metadata-results'));
  };

  test('SSL issues, DNS records, crawled URLs and endpoints are sections of the detail', async () => {
    stubFetch({
      '/metadata-results': json([{
        id: 'm1', url: 'https://a.example', status_code: 200, has_expired_ssl: true, dns_a_records: ['192.0.2.7'],
        katana_results: '["https://a.example/crawled"]',
        ffuf_results: '{"endpoints":[{"path":"admin","status":403,"size":2048}]}',
      }]),
    });
    await open();
    fireEvent.click(screen.getByRole('tab', { name: /Network ranges/ }));
    expect(screen.getByText('netblock')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: /Metadata/ }));
    expect(screen.getByRole('searchbox')).toBeInTheDocument();
    fireEvent.click(await screen.findByText('https://a.example'));
    expect(screen.getByText('Expired SSL')).toBeInTheDocument();
    expect(screen.getByText('192.0.2.7')).toBeInTheDocument();
    expect(screen.getByText('https://a.example/crawled')).toBeInTheDocument();
    expect(screen.getByText(/^\/admin \(403, 2/)).toBeInTheDocument();
    expect(screen.queryByText('IP address')).toBeNull();
  });

  test('a failed request is an error, not an empty list', async () => {
    stubFetch({ '/metadata-results': { ok: false, status: 500, json: async () => ({}) } });
    await open();
    fireEvent.click(screen.getByRole('tab', { name: /Metadata/ }));
    expect(await screen.findByText('Could not load the metadata results.')).toBeInTheDocument();
    expect(screen.queryByText('No metadata captured yet')).toBeNull();
  });
});

test('the Company metadata shows the score the server gave, when it gave one', async () => {
  const answers = (rows) => ({ '/metadata-results': json(rows), '/status/p1': json({ status: 'success' }) });
  const open = async () => {
    const view = render(<LiveWebServersResultsModal show onHide={() => {}} activeTarget={TARGET} mostRecentIPPortScan={{ scan_id: 'p1', status: 'success' }} />);
    fireEvent.click(await screen.findByRole('tab', { name: /Metadata/ }));
    await screen.findByText('https://203.0.113.27');
    return view;
  };
  const rows = [{ id: 'a', url: 'https://203.0.113.27', status_code: 200, roi_score: 97 }, { id: 'b', url: 'https://203.0.113.26', status_code: 200, roi_score: 16 }];
  stubFetch(answers(rows));
  const { unmount } = await open();
  expect(screen.getByRole('columnheader', { name: /Score/ })).toBeInTheDocument();
  expect(screen.getByRole('columnheader', { name: /Content length/ })).toBeInTheDocument();
  expect(screen.getByText('97')).toBeInTheDocument();
  unmount();

  stubFetch(answers(rows.map(({ roi_score, ...rest }) => rest)));
  await open();
  expect(screen.queryByRole('columnheader', { name: /Score/ })).toBeNull();
});

test('Metadata and ROI say that they are loading or failed, not that there is nothing', () => {
  const { rerender } = render(<MetaDataModal showMetaDataModal targetURLs={[]} loading />);
  expect(screen.getByText('Loading URLs\u2026')).toBeInTheDocument();
  expect(screen.queryByText('No metadata captured yet')).toBeNull();
  rerender(<MetaDataModal showMetaDataModal targetURLs={[]} error />);
  expect(screen.getByText("We couldn't load these URLs.")).toBeInTheDocument();

  const noUrls = [];
  rerender(<ROIReport show targetURLs={noUrls} loading />);
  expect(screen.getByText('Loading targets\u2026')).toBeInTheDocument();
  rerender(<ROIReport show targetURLs={noUrls} error />);
  expect(screen.getByText("We couldn't load these targets.")).toBeInTheDocument();
  rerender(<ROIReport show targetURLs={noUrls} />);
  expect(screen.getByText('No targets to score yet')).toBeInTheDocument();
});

test('a server that is a target already is not offered again because httpx wrote its default port', async () => {
  stubFetch({ '/scopetarget/read': json([{ id: 't2', type: 'URL', scope_target: 'https://up.example' }]) });
  const urls = [{ id: 'u1', url: 'https://up.example:443', status_code: 200, no_longer_live: false }];
  for (const ui of [
    <MetaDataModal showMetaDataModal targetURLs={urls} />,
    <ROIReport show targetURLs={urls} />,
  ]) {
    const { unmount } = render(ui);
    fireEvent.click(await screen.findByText('https://up.example:443'));
    expect(await screen.findByRole('button', { name: 'Scope target added' })).toBeDisabled();
    unmount();
  }
});

test('Metadata and ROI leave out servers that are no longer live until asked', async () => {
  const urls = [
    { id: 'u1', url: 'https://up.example', status_code: 200, no_longer_live: false },
    { id: 'u2', url: 'https://gone.example', status_code: 200, no_longer_live: true },
  ];
  for (const ui of [
    <MetaDataModal showMetaDataModal targetURLs={urls} />,
    <ROIReport show targetURLs={urls} />,
  ]) {
    const { unmount } = render(ui);
    expect(await screen.findByText('https://up.example')).toBeInTheDocument();
    expect(screen.queryByText('https://gone.example')).toBeNull();

    fireEvent.click(screen.getByLabelText('Show servers that are no longer live (1)'));
    expect(await screen.findByText('https://gone.example')).toBeInTheDocument();
    expect(screen.getAllByText('No longer live')).toHaveLength(1);
    unmount();
  }

  const allGone = [urls[1]];
  const { rerender } = render(<MetaDataModal showMetaDataModal targetURLs={allGone} />);
  expect(screen.getByText('No server is live now')).toBeInTheDocument();
  rerender(<MetaDataModal showMetaDataModal targetURLs={[urls[0]]} />);
  expect(screen.queryByLabelText(/no longer live/)).toBeNull();
});

test('a vector tool finding shows its caveat, URL and composed request', async () => {
  const finding = {
    id: 'f1', tool: 'domdig', kind: 'V', kind_label: 'Executed', url: '', domain: 'a.example', vector_path: '/x',
    explain: { title: 'DOM XSS', what_it_proved: 'It ran', references: ['https://ref.example/dom'], validation_steps: ['Generic step'] },
    reproduction: {
      url: 'https://a.example/x?q=1', caveat: 'Rebuilt from the vector.', raw_request: 'GET /x?q=1 HTTP/1.1\nHost: a.example\n\n',
      steps: ['Open the URL above in a browser'],
    },
  };
  stubFetch({ '/results': json({ findings: [finding], skipped: [], untested: [], traces: [] }), '/status': json({}) });
  render(<VectorToolResultsModal show handleClose={() => {}} activeTarget={TARGET} tool={{ key: 'domdig', name: 'domdig' }} category="xss" />);
  fireEvent.click((await screen.findAllByText('GET a.example/x'))[0]);

  expect(screen.getByText('Rebuilt from the vector.')).toBeInTheDocument();
  expect(screen.getByText('https://a.example/x?q=1')).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Open in browser' })).toHaveAttribute('href', 'https://a.example/x?q=1');
  expect(screen.getByText('Request (composed, not captured)')).toBeInTheDocument();
  expect(screen.getByText('https://ref.example/dom')).toBeInTheDocument();
  expect(screen.queryByText('Generic step')).toBeNull();
});

test('the WAF probe names the edge and marks an assumed rate', () => {
  const verdict = {
    safe_rps: 5, safe_rps_confidence: 'assumed',
    edge: { vendors: ['Cloudflare'], bot_manager: null, is_challenge_wall: true },
  };
  render(
    <WAFProbeResultsModal
      show handleClose={() => {}} activeTarget={TARGET}
      mostRecentWAFProbeScan={{ scan_id: 'p1', status: 'success', result: JSON.stringify({ verdict, run: {} }) }}
    />
  );
  expect(screen.getByText('5 req/s (assumed)')).toBeInTheDocument();
  expect(screen.getByText('Cloudflare (challenge page)')).toBeInTheDocument();
});

test('a measured but not verified WAF probe rate is not called assumed', () => {
  const verdict = { safe_rps: 40, safe_rps_confidence: 'inferred' };
  render(
    <WAFProbeResultsModal
      show handleClose={() => {}} activeTarget={TARGET}
      mostRecentWAFProbeScan={{ scan_id: 'p1', status: 'success', result: JSON.stringify({ verdict, run: {} }) }}
    />
  );
  expect(screen.getByText('40 req/s (inferred)')).toBeInTheDocument();
});

test('a keyed scan says how much it read, and why it failed, in the words of the server', () => {
  const partial = 'Read 500 of 1,240 certificates (5 of 13 pages). To see more, raise the number of pages.';
  const scan = { scan_id: 'c1', status: 'success', result: JSON.stringify({ domains: ['a.example'] }), error: partial };
  const { rerender } = render(<CensysCompanyResultsModal show handleClose={() => {}} scan={scan} />);
  expect(screen.getByText(partial).closest('.af-callout--warning')).not.toBeNull();
  const denied = 'Your Censys plan or role does not allow this search (403).';
  rerender(<CensysCompanyResultsModal show handleClose={() => {}} scan={{ ...scan, status: 'error', result: '', error: denied }} />);
  expect(screen.getByText(denied).closest('.af-callout--warning')).toBeNull();
});

test('the attack surface graph counts the assets the filter leaves and can clear it', async () => {
  const assets = ['a.example', 'b.example'].map((name) => ({ id: name, asset_type: 'fqdn', asset_identifier: name }));
  stubFetch({ '/api/attack-surface-assets/t1': json({ assets }) });
  render(<AttackSurfaceVisualizationModal show onHide={() => {}} scopeTargetId="t1" />);
  expect(await screen.findByText('2 assets')).toBeInTheDocument();
  typeFilter('a.example');
  const counter = document.querySelector('.af-filter-meta-count');
  expect(counter).toHaveTextContent('1 of 2');
  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(counter).toHaveTextContent('2 assets');
});

test('the attack surface graph shows one node for each type until it is opened', async () => {
  const assets = [
    ...Array.from({ length: 1200 }, (_, i) => ({
      id: `d${i}`, asset_type: 'fqdn', asset_identifier: `h${i}.example`, fqdn: `h${i}.example`, resolved_ips: [`192.0.2.${i % 50}`],
    })),
    ...Array.from({ length: 50 }, (_, i) => ({
      id: `i${i}`, asset_type: 'ip_address', asset_identifier: `192.0.2.${i}`, ip_address: `192.0.2.${i}`,
    })),
  ];
  stubFetch({ '/api/attack-surface-assets/t1': json({ assets }) });
  render(<AttackSurfaceVisualizationModal show onHide={() => {}} scopeTargetId="t1" />);
  const domains = await screen.findByRole('button', { name: /^Domains ?1,200$/ });
  const nodes = () => graph.props.graphData.nodes;
  expect(nodes().map((n) => [n.type, n.total])).toEqual([['ip_address', 50], ['fqdn', 1200]]);
  expect(graph.props.graphData.links).toEqual([expect.objectContaining({ count: 1200 })]);

  const group = nodes()[1];
  act(() => graph.props.onNodeClick(group));
  expect(domains).toHaveAttribute('aria-pressed', 'true');
  expect(nodes()).toHaveLength(102);
  expect(nodes().at(-1)).toBe(group);
  expect(screen.getByText(/shows the 100 best connected assets/)).toBeInTheDocument();
  fireEvent.click(domains);
  expect(nodes()).toHaveLength(2);

  // Few assets are readable one by one, so a search shows what it finds.
  typeFilter('h1199');
  expect(nodes().filter((n) => n.asset).map((n) => n.label)).toEqual(['h1199.example']);
  typeFilter('nothing like this');
  expect(screen.getByText('No assets match these filters')).toBeInTheDocument();
});

test('Amass Intel and Metabigor say which ranges came from RIPEstat', async () => {
  const ranges = (own) => json([
    { id: 'r1', cidr_block: '192.0.2.0/25', asn: 'AS64500', scan_type: own },
    { id: 'r2', cidr_block: '192.0.2.0/24', asn: 'AS64500', scan_type: 'ripestat' },
  ]);
  const run = { scan_id: 's1', status: 'success', company_name: 'Example' };
  const rowOf = async (cidr) => (await screen.findByText(cidr)).closest('tr').textContent;

  stubFetch({ '/api/amass-intel/s1/networks': ranges('') });
  const { unmount } = render(<AmassIntelResultsModal showAmassIntelResultsModal handleCloseAmassIntelResultsModal={() => {}} amassIntelResults={run} />);
  expect(await rowOf('192.0.2.0/25')).toContain('Amass Intel');
  expect(await rowOf('192.0.2.0/24')).toContain('RIPEstat');
  unmount();

  stubFetch({ '/api/metabigor-company/s1/networks': ranges('net') });
  render(<MetabigorCompanyResultsModal showMetabigorCompanyResultsModal handleCloseMetabigorCompanyResultsModal={() => {}} metabigorCompanyResults={run} />);
  expect(await rowOf('192.0.2.0/25')).toContain('Metabigor');
  expect(await rowOf('192.0.2.0/24')).toContain('RIPEstat');
});
