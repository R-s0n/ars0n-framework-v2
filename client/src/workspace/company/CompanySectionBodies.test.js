import { render, screen } from '@testing-library/react';
import { CompanyLiveWebServersBody } from './CompanySectionBodies';

let hasEverRun;
vi.mock('../../scan/useScanState', () => ({
  useScanState: () => ({ state: 'idle', hasEverRun }),
  useScanActions: () => ({ start: () => {} }),
}));
vi.mock('../../components/ui', () => ({
  CardGrid: ({ cards }) => <div>{cards.map((c) => <div key={c.cardKey}>{c.element}</div>)}</div>,
  ToolCard: ({ steps }) => <ul>{steps.map((s) => <li key={s.key}>{`${s.key}: ${s.meta}`}</li>)}</ul>,
}));

test.each([[false, 'Not run yet'], [true, '0 live web servers']])('port scan that has run: %s', (ran, meta) => {
  hasEverRun = ran;
  render(<CompanyLiveWebServersBody ws={{ mostRecentIPPortScan: { live_web_servers_found: 0 } }} />);
  expect(screen.getByText(`ip-port: ${meta}`)).toBeInTheDocument();
});
