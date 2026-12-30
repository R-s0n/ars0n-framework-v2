import { describe, it, expect, vi, afterEach } from 'vitest';
import { act, render, screen, fireEvent, cleanup, within } from '@testing-library/react';
import OverviewPane from './OverviewPane';
import AutoScanPanel from './AutoScanPanel';
import { computeAutoScanProgress } from '../../utils/autoScanProgress';
import { WORKFLOWS, validateSections, toolsCellText } from '../sections';
import { resolveEffectiveWorkflow } from '../sections/customWorkflow';
import { WorkspaceContext } from '../WorkspaceContext';
import { createScanStore } from '../../scan/scanStore';
import ScanStateProvider from '../../scan/ScanStateProvider';

afterEach(() => {
  cleanup();
});

describe('OverviewPane and AutoScanPanel (BUILD-SPEC 1.17 A15)', () => {
  it('Company shows 6 pinned tiles with generated "from" footers and expandable "More results (2 kinds)"', () => {
    const store = createScanStore({ persist: false });
    const ws = {
      activeTarget: { id: 'c1', type: 'Company', scope_target: 'Northwind Group' },
      mostRecentAmassIntelScan: { status: 'success' },
      amassIntelNetworkRanges: [{ cidr: '1.2.3.0/24' }, { cidr: '1.2.4.0/24' }],
      mostRecentIPPortScan: { live_web_servers_found: 412 },
      consolidatedCompanyDomainsCount: 214,
      mostRecentAmassEnumCompanyScanStatus: 'success',
      amassEnumCompanyCloudDomains: Array.from({ length: 37 }, (_, i) => `c${i}`),
      attackSurfaceASNsCount: 8,
      attackSurfaceNetworkRangesCount: 2,
      attackSurfaceIPAddressesCount: 12288,
      attackSurfaceFQDNsCount: 100,
      attackSurfaceCloudAssetsCount: 37,
      mostRecentDNSxCompanyScanStatus: 'success',
      dnsxCompanyDnsRecords: Array.from({ length: 19 }, (_, i) => ({ id: i })),
      mostRecentNucleiScan: { status: 'success' },
      getNucleiTotalFindings: () => 23,
      getNucleiImpactfulFindings: () => 4,
    };

    render(
      <ScanStateProvider store={store} targetId="c1">
        <WorkspaceContext.Provider value={ws}>
          <OverviewPane workflow={WORKFLOWS.company} ws={ws} />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );

    expect(screen.getByRole('heading', { name: 'Northwind Group' })).toBeInTheDocument();
    expect(screen.getByText(/Company workflow\. 11 lessons/i)).toBeInTheDocument();
    const kpiRegion = screen.getByRole('region', { name: 'Key metrics' });
    expect(within(kpiRegion).getByText('Network ranges')).toBeInTheDocument();
    expect(within(kpiRegion).getByText('from ASN and network ranges')).toBeInTheDocument();
    expect(within(kpiRegion).getByText('12,288')).toBeInTheDocument();

    const moreBtn = screen.getByRole('button', { name: /More results/i });
    expect(moreBtn.textContent).toContain('2 kinds');
    expect(moreBtn.textContent).toContain('ASNs, DNS records');
    expect(moreBtn).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(moreBtn);
    expect(moreBtn).toHaveAttribute('aria-expanded', 'true');
    const moreList = document.getElementById('af-more-results');
    expect(moreList).toBeTruthy();
    expect(within(moreList).getByText('ASNs')).toBeInTheDocument();
    expect(within(moreList).getByText('DNS records')).toBeInTheDocument();
    expect(within(moreList).getByRole('link', { name: 'Full attack surface' })).toBeInTheDocument();
    expect(within(moreList).getByRole('link', { name: 'Cloud assets (DNS)' })).toBeInTheDocument();
  });

  it('AutoScanPanel names a failed step, its reason and the tools that are switched off', () => {
    const progress = computeAutoScanProgress({
      currentStep: 'consolidate',
      turnedOff: new Map([['gau', true]]),
      session: { steps_run: ['amass', 'sublist3r'], failed_steps: { amass: 'The scan timed out.' } },
    });
    render(
      <WorkspaceContext.Provider value={{ autoScan: { status: 'running', isLive: true, ...progress } }}>
        <AutoScanPanel />
      </WorkspaceContext.Provider>
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show the steps of Active enumeration' }));
    expect(screen.getByText('0 of 1 done \u00b7 1 failed')).toBeInTheDocument();
    expect(screen.getByText('Failed: The scan timed out.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show the steps of Subdomain scraping' }));
    expect(screen.getByText('Skipped: turned off')).toBeInTheDocument();
  });

  it.each([
    ['completed', '2 of 14 steps failed: Nuclei, Metadata', 'status'],
    ['failed', 'The api restarted during this run.', 'alert'],
  ])('AutoScanPanel says how a run that ended %s went', (status, endMessage, role) => {
    render(
      <WorkspaceContext.Provider value={{ autoScan: { status, isLive: false, endMessage, ...computeAutoScanProgress({}) } }}>
        <AutoScanPanel />
      </WorkspaceContext.Provider>
    );
    expect(screen.getByText(endMessage).closest(`[role="${role}"]`)).toBeInTheDocument();
  });

  it('names a step the custom workflow leaves out by its title, and says "1 lesson"', () => {
    const workflow = resolveEffectiveWorkflow('wildcard', {
      id: 'cw-1', name: 'Nuclei only', base: 'wildcard', steps: [{ id: 'nuclei', parent: null }],
    });
    render(
      <ScanStateProvider store={createScanStore({ persist: false })}>
        <WorkspaceContext.Provider value={{ activeTarget: { id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' } }}>
          <OverviewPane workflow={workflow} />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );
    expect(document.body.textContent).toMatch(/Wildcard workflow\. 1 lesson(?!s)/);
    expect(document.body.textContent).toContain('from Consolidate and probe, round 1');
    expect(document.body.textContent).not.toContain('consolidate-round-1');
  });

  it('rejects a 7th pinned KPI tile in validateSections', () => {
    const sevenKpis = [
      ...WORKFLOWS.company.kpis,
      { kind: 'extra', label: 'Extra', value: () => 1, from: ['nuclei'] },
    ];
    expect(() => validateSections({ ...WORKFLOWS.company, kpis: sevenKpis })).toThrow(/max is 6/i);
  });

  it('Wildcard shows no More results tile, displays Screenshots count only after a Metadata or Screenshots run ended, and renders AutoScanPanel', () => {
    const store = createScanStore({ persist: false });
    const baseWs = {
      activeTarget: { id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' },
      screenshotCount: 241,
      mostRecentMetaDataScan: null,
      mostRecentNucleiScreenshotScan: null,
      autoScan: {
        status: 'running',
        currentStep: 'httpx_round2',
        sectionIndex: '05',
        sectionCount: 9,
        label: 'Section 05 of 09: Consolidate and probe, round 2 (httpx)',
        startedAt: Date.now() - 60000,
        limits: {
          subdomains: { value: 2391, max: 2500, over: false },
          liveServers: { value: 268, max: 500, over: false },
        },
        sections: [
          {
            sectionId: 'active-enumeration',
            index: '01',
            title: 'Active enumeration',
            state: 'done',
            stepsEnabled: 1,
            stepsDone: 1,
            steps: [{ key: 'amass', state: 'done' }],
          },
          {
            sectionId: 'consolidate-round-2',
            index: '05',
            title: 'Consolidate and probe, round 2',
            state: 'current',
            stepsEnabled: 2,
            stepsDone: 1,
            steps: [
              { key: 'consolidate_round2', state: 'done' },
              { key: 'httpx_round2', state: 'current' },
            ],
          },
        ],
        actions: {},
      },
    };

    const { rerender } = render(
      <ScanStateProvider store={store} targetId="w1">
        <WorkspaceContext.Provider value={baseWs}>
          <OverviewPane
            workflow={WORKFLOWS.wildcard}
            ws={baseWs}
            overviewExtra={<AutoScanPanel ws={baseWs} />}
          />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );

    expect(screen.queryByRole('button', { name: /More results/i })).toBeNull();
    const kpiRegion = screen.getByRole('region', { name: 'Key metrics' });
    const shotTile = within(kpiRegion).getByRole('link', { name: /Screenshots/i });
    expect(shotTile.textContent).toContain('-');

    // Only running section expanded by default in AutoScanPanel
    expect(screen.getByRole('button', { name: 'Show the steps of Consolidate and probe, round 2' }))
      .toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('button', { name: 'Show the steps of Active enumeration' }))
      .toHaveAttribute('aria-expanded', 'false');

    // Once a Metadata scan completes, Screenshots shows 241
    const withMetaWs = {
      ...baseWs,
      mostRecentMetaDataScan: { status: 'success', total_urls: 268 },
    };
    rerender(
      <ScanStateProvider store={store} targetId="w1">
        <WorkspaceContext.Provider value={withMetaWs}>
          <OverviewPane
            workflow={WORKFLOWS.wildcard}
            ws={withMetaWs}
            overviewExtra={<AutoScanPanel ws={withMetaWs} />}
          />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );
    expect(within(kpiRegion).getByRole('link', { name: /Screenshots/i }).textContent).toContain('241');
  });

  it('Tools cell truncates past 3 tools, switches to count on failure/chosen needs-setup, and Needs attention shows chosen only and caps at 3 with "+N more"', () => {
    // Subdomain scraping has 5 tools: Passive OSINT, Assetfinder, GAU, CTL, Subfinder
    const subSec = WORKFLOWS.wildcard.sections.find((s) => s.id === 'subdomain-scraping');
    expect(toolsCellText(subSec, {})).toBe('Passive OSINT, Assetfinder, GAU +2 more');
    expect(toolsCellText(subSec, { failed: 1 })).toBe('5 tools · 1 failed');
    expect(toolsCellText(subSec, { needsSetupChosen: 2 })).toBe('5 tools · 2 need setup');

    // Needs attention: 4 problems (3 failed + 1 chosen needs-setup; plus 1 unchosen needs-setup excluded)
    const store = createScanStore({ persist: false });
    store.publish('sublist3r', { toolKey: 'sublist3r', targetId: 'w1', sectionKey: 'wildcard/subdomain-scraping', status: 'failed', hasEverRun: true });
    store.publish('assetfinder', { toolKey: 'assetfinder', targetId: 'w1', sectionKey: 'wildcard/subdomain-scraping', status: 'failed', hasEverRun: true });
    store.publish('gau', { toolKey: 'gau', targetId: 'w1', sectionKey: 'wildcard/subdomain-scraping', status: 'failed', hasEverRun: true });
    store.publish('ctl', { toolKey: 'ctl', targetId: 'w1', sectionKey: 'wildcard/subdomain-scraping', status: 'completed', hasEverRun: true });
    store.publish('subfinder', { toolKey: 'subfinder', targetId: 'w1', sectionKey: 'wildcard/subdomain-scraping', status: 'not_run', hasEverRun: false });

    const ws = {
      activeTarget: { id: 'w1', type: 'Wildcard', scope_target: '*.example.com' },
      autoScan: { status: 'idle', config: {} },
    };

    render(
      <ScanStateProvider store={store} targetId="w1">
        <WorkspaceContext.Provider value={ws}>
          <OverviewPane
            workflow={WORKFLOWS.wildcard}
            ws={ws}
            needsSetupTools={new Set(['ctl', 'subfinder'])}
            needsSetupDetails={{
              ctl: { text: 'CTL needs a setting.' },
              subfinder: { text: 'Subfinder unchosen setup.' },
            }}
          />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );

    const attn = screen.getByRole('region', { name: 'Needs attention' });
    // Badge says 4 (3 failed + 1 chosen CTL; unchosen subfinder excluded)
    expect(within(attn).getByText('4')).toBeInTheDocument();
    // Only 3 shown initially + "1 more" button
    expect(within(attn).queryByText(/CTL needs setup/i)).toBeNull();
    expect(within(attn).queryByText(/Subfinder/i)).toBeNull();
    fireEvent.click(within(attn).getByRole('button', { name: '1 more' }));
    expect(within(attn).getByText(/CTL needs setup: CTL needs a setting\./i)).toBeInTheDocument();
    expect(within(attn).queryByText(/Subfinder unchosen/i)).toBeNull();
  });

  it('Cancel under Running now asks first for an older run, then cancels it', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({ cancelled: true }),
    });
    const store = createScanStore({ persist: false });
    store.publish('subfinder', {
      toolKey: 'subfinder',
      targetId: 'w1',
      status: 'running',
      runId: 'sf-1',
      startedAt: Date.now() - 5 * 60 * 1000,
    });
    const ws = { activeTarget: { id: 'w1', type: 'Wildcard', scope_target: '*.x.example' }, autoScan: { status: 'idle', config: {} } };
    render(
      <ScanStateProvider store={store} targetId="w1">
        <WorkspaceContext.Provider value={ws}>
          <OverviewPane workflow={WORKFLOWS.wildcard} ws={ws} />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );

    const running = screen.getByRole('region', { name: 'Running now' });
    fetchMock.mockClear();
    fireEvent.click(within(running).getByRole('button', { name: 'Cancel' }));
    expect(fetchMock).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(within(running).getByRole('button', { name: /^Cancel \w/ }));
    });
    expect(fetchMock).toHaveBeenCalledWith('/api/scans/subfinder/sf-1/cancel', expect.objectContaining({ method: 'POST' }));
    vi.restoreAllMocks();
  });
});
