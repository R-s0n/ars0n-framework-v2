import React from 'react';
import { describe, test, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import RunHistorySheet from './RunHistorySheet';
import AutoScanHistoryModal from '../../modals/AutoScanHistoryModal';

afterEach(() => {
  cleanup();
});

describe('RunHistorySheet and AutoScanHistoryModal (BUILD-SPEC 3.11, 4-A3)', () => {
  test('generates status chips from present runs only, masks command secrets, and opens run panel on row click', () => {
    const onOpenRun = vi.fn();
    const runs = [
      {
        scan_id: 'run-1',
        status: 'success',
        created_at: '2026-12-20T10:00:00Z',
        execution_time: '45s',
        domains_found: 12,
        command: 'curl "https://api.shodan.io/dns/domain/example.com?key=abc123def456ghi789jkl"',
      },
      {
        scan_id: 'run-2',
        status: 'error',
        created_at: '2026-12-21T12:00:00Z',
        execution_time: '4s',
        domains_found: 0,
        error: 'Rate limit exceeded',
        stderr: 'HTTP 429 for key=abc123def456ghi789jkl',
        command: 'curl "https://api.shodan.io/dns/domain/example.com?key=abc123def456ghi789jkl"',
      },
      {
        scan_id: 'run-3',
        status: 'cancelled',
        created_at: '2026-12-19T08:00:00Z',
        execution_time: '12s',
        domains_found: 3,
      },
    ];

    render(
      <RunHistorySheet
        show
        onHide={() => {}}
        title="Shodan CLI / API history"
        lead="Northwind Group · Root domains (API sources) · select a run to open its results"
        runs={runs}
        foundLabel="Domains"
        foundValue={(r) => r.domains_found}
        onOpenRun={onOpenRun}
        tableId="test-shodan-history"
      />
    );

    // Status chips generated only for states present
    expect(screen.getByRole('button', { name: /Completed/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Failed/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cancelled/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Partial/ })).toBeNull();

    // Footer meta shows run count
    expect(document.querySelector('.af-modal-meta')?.textContent).toBe('3 runs');

    // Command secret is masked by default
    expect(screen.queryByText(/abc123def456ghi789jkl/)).toBeNull();
    expect(screen.getAllByText(/key=\*\*\*\*/).length).toBeGreaterThan(0);

    // Clicking the failed row opens the run panel with masked stderr and Open results button
    const failedRow = screen.getByText('Failed', { selector: '.af-pill *' }).closest('tr');
    fireEvent.click(failedRow);

    expect(screen.getByText('Rate limit exceeded')).toBeInTheDocument();
    expect(screen.getByText('HTTP 429 for key=****')).toBeInTheDocument();
    expect(screen.getByText(/Copies the command with the key masked/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open results' }));
    expect(onOpenRun).toHaveBeenCalledWith(runs[1]);
  });

  test('AutoScanHistoryModal renders full tool names instead of abbreviations', () => {
    const sessions = [
      {
        session_id: 'sess-1',
        start_time: '2026-12-21T10:00:00Z',
        duration: '12m 30s',
        status: 'completed',
        final_consolidated_subdomains: 420,
        final_live_web_servers: 84,
        config: {
          amass: true,
          sublist3r: true,
          subfinder: true,
          consolidate_httpx_round1: true,
          nuclei: true,
        },
      },
    ];

    render(
      <AutoScanHistoryModal
        show
        handleClose={() => {}}
        sessions={sessions}
        scopeTarget="*.northwind.example"
      />
    );

    expect(screen.getByText('Auto scan history')).toBeInTheDocument();
    expect(screen.queryByText('SL3')).toBeNull();
    expect(screen.queryByText('SDS')).toBeNull();

    const expandBtn = screen.getByRole('button', { name: 'Show steps by section' });
    fireEvent.click(expandBtn);
    expect(screen.getByText('Passive OSINT')).toBeInTheDocument();
    expect(screen.getByText('Subfinder')).toBeInTheDocument();
    expect(screen.getByText('Amass Enum')).toBeInTheDocument();
  });

  test('AutoScanHistoryModal shows what ran, what was skipped or failed, and why', () => {
    const config = {
      amass: true, sublist3r: true, assetfinder: true, nuclei_screenshot: true, metadata: true, nuclei: true,
    };
    const session = {
      session_id: 'sess-1',
      start_time: '2026-12-21T10:00:00Z',
      status: 'cancelled',
      config,
      steps_run: ['amass', 'assetfinder', 'nuclei-screenshot'],
      skipped_steps: [{ step: 'sublist3r', tool_key: 'sublist3r', reason: 'turned_off' }],
      failed_steps: { amass: 'The scan timed out.' },
    };
    const old = { session_id: 'sess-2', start_time: '2026-01-01T10:00:00Z', status: 'completed', config };

    render(<AutoScanHistoryModal show handleClose={() => {}} sessions={[session, old]} />);
    const [first, second] = screen.getAllByRole('button', { name: 'Show steps by section' });
    const sectionText = (title) => screen.getByText(title).closest('.af-autoscan-history-group').textContent;

    fireEvent.click(first);
    expect(sectionText('Active enumeration')).toBe('Active enumeration1 of 1 ran, 1 failedAmass EnumFailed: The scan timed out.');
    expect(sectionText('Subdomain scraping')).toMatch(/Passive OSINTSkipped: turned off/);
    expect(sectionText('Subdomain scraping')).toMatch(/AssetfinderDone/);
    expect(sectionText('Decision point')).toMatch(/1 of 2 ran.*ScreenshotsDone.*MetadataNot reached/);
    expect(sectionText('Nuclei scanning')).toMatch(/0 of 1 ran.*NucleiNot reached/);
    fireEvent.click(first);

    fireEvent.click(second);
    expect(sectionText('Nuclei scanning')).toMatch(/1 of 1 included.*NucleiIncluded/);
  });
});
