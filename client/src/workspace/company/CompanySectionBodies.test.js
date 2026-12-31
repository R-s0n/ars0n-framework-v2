import React from 'react';
import { describe, expect, test, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { CompanyLiveWebServersBody } from './CompanySectionBodies';
import InvestigateCard from './InvestigateCard';

let hasEverRun;
vi.mock('../../scan/useScanState', () => ({
  useScanState: () => ({ state: 'idle', hasEverRun }),
  useScanActions: () => ({ start: () => {} }),
}));
vi.mock('../../components/ui', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    CardGrid: ({ cards }) => <div>{cards.map((c) => <div key={c.cardKey}>{c.element}</div>)}</div>,
    ToolCard: ({ steps }) => (
      <ul>
        {steps.map((s) => (
          <li key={s.key}>
            {`${s.key}: ${s.meta}`}
            {s.disabledReason ? ` | ${s.disabledReason.text}` : ''}
          </li>
        ))}
      </ul>
    ),
  };
});

test.each([[false, 'Not run yet'], [true, '0 live web servers']])('port scan that has run: %s', (ran, meta) => {
  hasEverRun = ran;
  render(<CompanyLiveWebServersBody ws={{ mostRecentIPPortScan: { live_web_servers_found: 0 } }} />);
  expect(screen.getByText(new RegExp(`ip-port: ${meta}`))).toBeInTheDocument();
  expect(screen.getByText(/Consolidate network ranges in step 1 first/)).toBeInTheDocument();
});

describe('InvestigateCard states', () => {
  test('Before state lets the user pick a suggestion or type another domain', () => {
    const onStart = vi.fn();
    render(
      <InvestigateCard
        companyName="Northwind"
        domainCount={275}
        candidates={{
          suggestions: [
            { domain: 'northwind.example', names: 880 },
            { domain: 'northwind-canada.example', names: 115 },
          ],
          counts: { all: 275 },
        }}
        onStart={onStart}
      />
    );

    expect(screen.getByText("Which domain is surely Northwind's?")).toBeInTheDocument();
    expect(screen.getByText('northwind.example')).toBeInTheDocument();
    expect(screen.getByText('northwind-canada.example')).toBeInTheDocument();

    // Pick second suggestion and start
    fireEvent.click(screen.getByDisplayValue('northwind-canada.example'));
    fireEvent.click(screen.getByRole('button', { name: 'Investigate 275 domains' }));
    expect(onStart).toHaveBeenCalledWith('northwind-canada.example');

    // Pick Another domain and enter custom domain
    fireEvent.click(screen.getByDisplayValue('__other__'));
    fireEvent.change(screen.getByLabelText('Confirmed domain (optional)'), {
      target: { value: 'shop.northwind.example' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Investigate 275 domains' }));
    expect(onStart).toHaveBeenLastCalledWith('shop.northwind.example');
  });

  test('Run again asks the question first, then starts with the chosen domain, and never during a run', () => {
    const onStart = vi.fn();
    const card = React.createRef();
    const props = {
      ref: card,
      companyName: 'Northwind',
      domainCount: 275,
      candidates: {
        confirmed: { domain: 'northwind.example', by_user: true },
        run: { scan_id: 'inv-1', status: 'success', finished_at: new Date().toISOString() },
        counts: { theirs: 94, all: 275 },
      },
      onStart,
    };
    const { rerender } = render(<InvestigateCard {...props} />);
    expect(screen.queryByRole('radiogroup')).not.toBeInTheDocument();

    act(() => { card.current.runAgain(); });
    expect(screen.getByRole('radiogroup')).toBeInTheDocument();
    expect(onStart).not.toHaveBeenCalled();

    act(() => { card.current.runAgain(); });
    expect(onStart).toHaveBeenCalledTimes(1);
    expect(onStart).toHaveBeenCalledWith('northwind.example');

    rerender(<InvestigateCard {...props} liveScan={{ isLive: true }} />);
    act(() => { card.current.runAgain(); });
    expect(onStart).toHaveBeenCalledTimes(1);
  });

  test('Running state fills Public records bar to 100% once label is Visits and shows Right now', () => {
    render(
      <InvestigateCard
        companyName="Northwind"
        domainCount={275}
        liveScan={{ isLive: true }}
        rawScan={{
          status: 'running',
          progress_label: 'Visits',
          progress_done: 118,
          progress_total: 275,
          progress_item: 'helpsquad.example, nw-rewards.example and 7 more',
        }}
      />
    );

    expect(screen.getByText('Public records')).toBeInTheDocument();
    expect(screen.getByText('275 of 275')).toBeInTheDocument();
    expect(screen.getByText('One visit to each site')).toBeInTheDocument();
    expect(screen.getByText('118 of 275')).toBeInTheDocument();
    expect(screen.getByText('helpsquad.example, nw-rewards.example')).toBeInTheDocument();
    expect(screen.getByText(/and 7 more/)).toBeInTheDocument();
  });

  test('The last step shows the owners still to read and keeps the first two bars full', () => {
    render(
      <InvestigateCard
        companyName="Northwind"
        domainCount={275}
        rawScan={{
          scan_id: 'inv-1',
          status: 'running',
          progress_done: 9,
          progress_total: 42,
          progress_label: 'Owners',
          progress_item: '',
        }}
      />
    );
    expect(screen.getByText('Reading owners')).toBeInTheDocument();
    expect(screen.getAllByText('275 of 275')).toHaveLength(2);
    expect(screen.getByText('Registered owners')).toBeInTheDocument();
    expect(screen.getByText('9 of 42')).toBeInTheDocument();
  });

  test('Finished state renders four counts, Start here, What answered, and Choose wildcard targets', () => {
    const onOpenChooser = vi.fn();
    render(
      <InvestigateCard
        companyName="Northwind"
        domainCount={275}
        candidates={{
          confirmed: { domain: 'northwind.example', by_user: true },
          suggestions: [{ domain: 'northwind.example', names: 880 }],
          run: { scan_id: 'inv-1', status: 'success', finished_at: new Date().toISOString(), records_missing: 4 },
          counts: { theirs: 94, maybe: 42, none: 116, other: 23, unchecked: 0, all: 275 },
          answers: { ok: 160, no_address: 71, no_answer: 39, cut_off: 5 },
          needs_certificate_search: true,
          domains: [
            {
              domain: 'northwind.example',
              whose: 'proven',
              points: 50,
              names_below: 880,
              test_names: 301,
              signs: [{ says: 'yes', code: 'registered', value: 'NWT Holdings, Inc.' }],
            },
          ],
        }}
        onOpenChooser={onOpenChooser}
      />
    );

    expect(screen.getByText('94')).toBeInTheDocument();
    expect(screen.getByText("Northwind's")).toBeInTheDocument();
    expect(screen.getByText('Start here')).toBeInTheDocument();
    expect(screen.getByText('northwind.example')).toBeInTheDocument();
    expect(screen.getByText('What answered')).toBeInTheDocument();
    expect(screen.getByText('160')).toBeInTheDocument();
    expect(screen.getByText(/The registered owner could not be read for 4 domains/)).toBeInTheDocument();
    expect(screen.getByText(/Run CTL again to include certificate history/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Choose wildcard targets' }));
    expect(onOpenChooser).toHaveBeenCalledTimes(1);

    // Clicking Run again reveals the confirmation question
    fireEvent.click(screen.getByRole('button', { name: 'Run again' }));
    expect(screen.getByText("Which domain is surely Northwind's?")).toBeInTheDocument();
  });
});
