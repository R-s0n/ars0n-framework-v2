import { render, screen, within } from '@testing-library/react';
import { WildcardSubdomainScrapingBody } from './WildcardSectionBodies';

vi.mock('../../scan/useScanState', () => ({
  useScanState: () => ({ state: 'idle', hasEverRun: false }),
  useScanActions: () => ({ start: () => {} }),
}));
vi.mock('../../scan/useToolPreferences', () => ({
  useToolPreferences: () => ({ isTurnedOff: () => false }),
}));
vi.mock('../../components/ui', () => ({
  CardGrid: ({ cards }) => <div>{cards.map((c) => <div key={c.cardKey}>{c.element}</div>)}</div>,
  ToolCard: ({ toolKey, actions }) => (
    <section aria-label={toolKey}>
      {actions.configure && <button type="button">Configure</button>}
    </section>
  ),
}));

// Sublist3r and Assetfinder run with no settings of their own. The server's list of options says the
// same, see TestToolsWithoutSettings.
test('a tool without settings has no Configure button', () => {
  render(<WildcardSubdomainScrapingBody ws={{}} />);
  ['sublist3r', 'assetfinder'].forEach((key) => {
    expect(within(screen.getByRole('region', { name: key })).queryByRole('button', { name: 'Configure' })).toBeNull();
  });
  ['gau', 'ctl', 'subfinder'].forEach((key) => {
    expect(within(screen.getByRole('region', { name: key })).getByRole('button', { name: 'Configure' })).toBeInTheDocument();
  });
});
