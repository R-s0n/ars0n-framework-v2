import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import TargetsPage from './TargetsPage';
import * as auth from '../contexts/AuthContext';
import { TARGET_TYPES } from '../data/targetTypes';

const TARGETS = [
  { id: 'c1', type: 'Company', scope_target: 'Northwind Group', created_at: '2026-11-04T12:00:00Z' },
  { id: 'w1', type: 'Wildcard', scope_target: '*.contoso.example', created_at: '2026-11-30T12:00:00Z' },
  { id: 'w2', type: 'Wildcard', scope_target: '*.northwind.example', visibility: 'restricted', created_at: '2026-12-18T12:00:00Z' },
  { id: 'w3', type: 'Wildcard', scope_target: '*.adatum.example', created_at: '2026-12-20T12:00:00Z' },
  { id: 'u1', type: 'URL', scope_target: 'https://app.northwind.example', created_at: '2026-12-10T12:00:00Z' },
];

const METRICS_PAYLOAD = {
  metrics: {
    c1: { root_domains: 214, network_ranges: 48, cloud_assets: 37, live_servers: 412, findings: 23 },
    w1: { subdomains: 1962, live_servers: 412, findings: 12, impactful: 4 },
    w2: { subdomains: 2391, live_servers: 268, findings: 4, impactful: 1 },
    w3: { findings: 0 },
    u1: { attack_vectors: 40, endpoints: 1137, parameters: 6, findings: 7 },
  },
  definitions: {
    Company: [
      { key: 'root_domains', label: 'Root domains' },
      { key: 'network_ranges', label: 'Network ranges' },
      { key: 'cloud_assets', label: 'Cloud assets' },
      { key: 'live_servers', label: 'Live web servers' },
      { key: 'findings', label: 'Findings' },
    ],
    Wildcard: [
      { key: 'subdomains', label: 'Subdomains' },
      { key: 'live_servers', label: 'Live web servers' },
      { key: 'findings', label: 'Findings' },
      { key: 'impactful', label: 'Impactful findings' },
    ],
    URL: [
      { key: 'attack_vectors', label: 'Attack vectors' },
      { key: 'endpoints', label: 'Endpoints' },
      { key: 'parameters', label: 'Parameters' },
      { key: 'findings', label: 'Findings' },
    ],
  },
};

const SESSIONS_PAYLOAD = [
  { id: 's1', scope_target_id: 'w1', status: 'completed', started_at: '2026-12-20T10:00:00Z' },
  { id: 's2', scope_target_id: 'w2', status: 'paused', started_at: '2026-12-21T10:00:00Z' },
];

function mockFetch(metricsResponse = METRICS_PAYLOAD, sessionsResponse = SESSIONS_PAYLOAD) {
  global.fetch = vi.fn((url) => {
    const u = String(url);
    if (u.includes('/api/scope-target-metrics')) {
      if (metricsResponse instanceof Error) return Promise.reject(metricsResponse);
      return Promise.resolve({ ok: true, json: () => Promise.resolve(metricsResponse) });
    }
    if (u.includes('/api/api/auto-scan/sessions')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(sessionsResponse) });
    }
    return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
  });
}

beforeEach(() => {
  mockFetch();
});

afterEach(() => {
  cleanup();
});

describe('TargetsPage (BUILD-SPEC 1.12, 1.17 A9)', () => {
  it('shows All plus type chips with counts, generic columns, Assets noun with tooltip, and - vs 0', async () => {
    const onSelectTarget = vi.fn();
    const onOpenImport = vi.fn();

    render(
      <TargetsPage
        scopeTargets={TARGETS}
        activeTarget={TARGETS[1]}
        onSelectTarget={onSelectTarget}
        onOpenImport={onOpenImport}
      />
    );

    expect(screen.getByRole('heading', { level: 1, name: 'Scope targets' })).toBeInTheDocument();

    const typeGroup = screen.getByRole('group', { name: 'Target type' });
    expect(within(typeGroup).getByRole('button', { name: /All 5/i })).toBeInTheDocument();
    expect(within(typeGroup).getByRole('button', { name: /Company 1/i })).toBeInTheDocument();
    const wildcardChip = within(typeGroup).getByRole('button', { name: /Wildcard 3/i });
    expect(wildcardChip).toHaveAttribute('aria-pressed', 'true');
    expect(within(typeGroup).getByRole('button', { name: /URL 1/i })).toBeInTheDocument();

    // Wait for metrics to load
    await waitFor(() => {
      expect(screen.getByText('1,962 subdomains')).toBeInTheDocument();
    });

    // Tooltip on Assets lists server-defined metrics
    expect(screen.getByText('1,962 subdomains')).toHaveAttribute(
      'title',
      expect.stringContaining('Subdomains 1,962')
    );

    // Missing metric on *.adatum.example renders data-metric-empty="-" (not 0)
    const empties = document.querySelectorAll('[data-metric-empty]');
    expect(empties.length).toBeGreaterThan(0);
    expect(empties[0].textContent).toBe('-');

    // Switch to All -> generic columns show Company, Wildcard, and URL together
    fireEvent.click(within(typeGroup).getByRole('button', { name: /All 5/i }));
    expect(screen.getByText('214 root domains')).toBeInTheDocument();
    expect(screen.getByText('40 attack vectors')).toBeInTheDocument();

    // Without latest_runs, Company/URL Workflow state shows '-' with tooltip
    const unrecordedCells = screen.getAllByTitle('Recorded once run history ships');
    expect(unrecordedCells.length).toBeGreaterThanOrEqual(2);

    // Import button opens method chooser
    fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    expect(onOpenImport).toHaveBeenCalledTimes(1);

    // Clicking a row calls selectTarget
    fireEvent.click(screen.getByText('Northwind Group'));
    expect(onSelectTarget).toHaveBeenCalledWith(TARGETS[0]);
  });

  it('switches type filter to a Select when more than 4 target types are registered', async () => {
    const sixTypes = [
      ...TARGET_TYPES,
      { id: 'IPRange', label: 'IP range', labelInSentence: 'IP range', tag: 'IP range', headlineMetric: { key: 'hosts', noun: 'live hosts', nounOne: 'live host' }, hasAutoScan: false, rowActions: [] },
      { id: 'Mobile', label: 'Mobile app', labelInSentence: 'mobile app', tag: 'Mobile app', headlineMetric: { key: 'screens', noun: 'screens', nounOne: 'screen' }, hasAutoScan: false, rowActions: [] },
      { id: 'APISpec', label: 'API spec', labelInSentence: 'API spec', tag: 'API spec', headlineMetric: { key: 'ops', noun: 'operations', nounOne: 'operation' }, hasAutoScan: false, rowActions: [] },
    ];

    render(
      <TargetsPage
        scopeTargets={TARGETS}
        activeTarget={null}
        targetTypes={sixTypes}
      />
    );

    expect(screen.queryByRole('group', { name: 'Target type' })).toBeNull();
    const select = screen.getByRole('combobox', { name: 'Target type' });
    expect(select).toBeInTheDocument();
    expect(within(select).getByRole('option', { name: 'All types (5)' })).toBeInTheDocument();
    expect(within(select).getByRole('option', { name: 'API spec (0)' })).toBeInTheDocument();
  });

  it('sorts Findings descending first with missing below 0, supports Has findings + -term search, and reads latest_runs when present', async () => {
    mockFetch({
      ...METRICS_PAYLOAD,
      latest_runs: {
        c1: { kind: 'nuclei', status: 'completed', started_at: '2026-12-22T10:00:00Z' },
        u1: { kind: 'dalfox', status: 'failed', started_at: '2026-12-22T11:00:00Z' },
      },
    });

    render(<TargetsPage scopeTargets={TARGETS} activeTarget={null} />);

    await waitFor(() => {
      expect(screen.getByText('214 root domains')).toBeInTheDocument();
    });

    // latest_runs renders status words for Company (Completed) and URL (Failed)
    expect(screen.getByText('Failed')).toBeInTheDocument();

    // Has findings chip counts targets with findings > 0 (c1:23, w1:12, w2:4, u1:7 = 4)
    const findingsChip = screen.getByRole('button', { name: /Has findings 4/i });
    expect(findingsChip).toBeInTheDocument();

    // Sort Findings -> descending first: Northwind Group (23) comes first
    fireEvent.click(screen.getByRole('button', { name: 'Findings' }));
    const rows = document.querySelectorAll('tbody tr');
    expect(rows[0].textContent).toContain('Northwind Group');

    // Exclude search with -northwind
    const search = screen.getByRole('searchbox', { name: 'Filter targets' });
    fireEvent.change(search, { target: { value: '-northwind' } });
    expect(screen.queryByText('Northwind Group')).toBeNull();
    expect(screen.getByText('*.contoso.example')).toBeInTheDocument();
  });

  it('builds row menu with Open target URL only for URL rows (no Copy), bulk exports initialSelectedIds, and runs sequential deletes keeping failed rows selected', async () => {
    const onExport = vi.fn();
    const onManageAccess = vi.fn();
    const onDeleteTarget = vi
      .fn()
      .mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({ ok: false, error: 'Database busy' })
      .mockResolvedValueOnce({ ok: true });

    render(
      <TargetsPage
        scopeTargets={TARGETS}
        activeTarget={null}
        onExport={onExport}
        onManageAccess={onManageAccess}
        onDeleteTarget={onDeleteTarget}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('214 root domains')).toBeInTheDocument();
    });

    // Row menu on URL target includes Open target URL and no Copy
    fireEvent.click(screen.getByRole('button', { name: 'Actions for https://app.northwind.example' }));
    expect(screen.getByRole('menuitem', { name: 'Make active' })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Manage access' })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Scope rules' })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Open target URL' })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /Copy/i })).toBeNull();
    fireEvent.keyDown(document, { key: 'Escape' });

    // Row menu on Company target does NOT have Open target URL
    fireEvent.click(screen.getByRole('button', { name: 'Actions for Northwind Group' }));
    expect(screen.queryByRole('menuitem', { name: 'Open target URL' })).toBeNull();
    fireEvent.keyDown(document, { key: 'Escape' });

    // Select 3 mixed targets (Company + Wildcard + URL)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Northwind Group' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select *.contoso.example' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select https://app.northwind.example' }));

    expect(screen.getByText('3 selected')).toBeInTheDocument();

    // Bulk Export passes initialSelectedIds
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(onExport).toHaveBeenCalledWith(['c1', 'w1', 'u1']);

    // Bulk delete confirm text sums metrics and says "Delete 3 targets?" for mixed types
    fireEvent.click(screen.getByRole('button', { name: 'Delete 3 targets' }));
    expect(screen.getByRole('heading', { name: 'Delete 3 targets?' })).toBeInTheDocument();
    expect(screen.getByText(/This can't be undone\./i)).toBeInTheDocument();

    // Confirm delete -> runs sequentially; middle target fails and stays selected with reason shown
    const dangerBtn = screen.getAllByRole('button', { name: 'Delete 3 targets' })[1];
    fireEvent.click(dangerBtn);

    await waitFor(() => {
      expect(onDeleteTarget).toHaveBeenCalledTimes(3);
      expect(screen.getByText(/\*.contoso.example: Database busy/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('checkbox', { name: 'Select *.contoso.example' })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Select Northwind Group' })).not.toBeChecked();
  });

  it('offers the bulk export only to an administrator', async () => {
    const as = (user, isAdmin) => vi.spyOn(auth, 'useAuth').mockReturnValue({ user, isAdmin });
    for (const [user, isAdmin, count] of [[{ id: 'u' }, false, 0], [{ id: 'a' }, true, 1], [null, false, 1]]) {
      as(user, isAdmin);
      render(<TargetsPage scopeTargets={TARGETS} activeTarget={null} onExport={vi.fn()} />);
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Select *.contoso.example' }));
      expect(screen.getByRole('button', { name: 'Delete 1 target' })).toBeInTheDocument();
      expect(screen.queryAllByRole('button', { name: 'Export' })).toHaveLength(count);
      cleanup();
    }
    vi.restoreAllMocks();
  });

  it('renders empty state when a type has no targets and renders list even if metrics fail', async () => {
    mockFetch(new Error('metrics down'));
    render(<TargetsPage scopeTargets={[]} activeTarget={null} />);

    await waitFor(() => {
      expect(screen.getByText("Couldn't load target metrics. The list still works.")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Company 0/i }));
    expect(screen.getByText('No company targets yet')).toBeInTheDocument();
  });
});
