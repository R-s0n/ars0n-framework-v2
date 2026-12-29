import { render, screen } from '@testing-library/react';
import { CompanyLiveWebServersBody, rangeOwners } from './CompanySectionBodies';

let hasEverRun;
vi.mock('../../scan/useScanState', () => ({
  useScanState: () => ({ state: 'idle', hasEverRun }),
  useScanActions: () => ({ start: () => {} }),
}));
vi.mock('../../components/ui', () => ({
  CardGrid: ({ cards }) => <div>{cards.map((c) => <div key={c.cardKey}>{c.element}</div>)}</div>,
  ToolCard: ({ steps, description }) => (
    <div>
      <p>{description}</p>
      <ul>{steps.map((s) => <li key={s.key}>{`${s.key}: ${s.meta}`}</li>)}</ul>
    </div>
  ),
}));

test.each([[false, 'Not run yet'], [true, '0 live web servers']])('port scan that has run: %s', (ran, meta) => {
  hasEverRun = ran;
  render(<CompanyLiveWebServersBody ws={{ mostRecentIPPortScan: { live_web_servers_found: 0 } }} />);
  expect(screen.getByText(`ip-port: ${meta}`)).toBeInTheDocument();
});

test('the card names whose networks the port scan will reach', () => {
  const ranges = [{ organization: 'Acme Corp.' }, { organization: 'Acme Corp.' }, { organization: 'ACME-AS-XX Acme Unrelated Ltd' }, {}];
  render(<CompanyLiveWebServersBody ws={{ consolidatedNetworkRanges: ranges, consolidatedNetworkRangesCount: 4 }} />);
  expect(screen.getByText(/network ranges of Acme Corp\.; ACME-AS-XX Acme Unrelated Ltd for live hosts/)).toBeInTheDocument();
  expect(rangeOwners(['A', 'B', 'C', 'D', 'E'].map((organization) => ({ organization })))).toBe('A; B; C and 2 more');
  expect(rangeOwners(undefined)).toBe('');
});
