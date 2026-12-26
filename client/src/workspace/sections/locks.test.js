import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, act } from '@testing-library/react';
import { WORKFLOWS } from './index';
import {
  computeSectionLocks,
  resolveRunnableProvider,
  computeLockedStepCopy,
  diffUnlockedSections,
} from './locks';
import WorkflowPane from '../WorkflowPane';
import { WorkspaceContext } from '../WorkspaceContext';
import { createScanStore } from '../../scan/scanStore';
import ScanStateProvider from '../../scan/ScanStateProvider';

afterEach(() => {
  cleanup();
});

describe('Step locks and LockedStepPanel (Nested Workflows Section 2)', () => {
  it('leaves every step open when targetData is null/loading/error or key is missing', () => {
    expect(computeSectionLocks(WORKFLOWS.company, null, {}, null)).toEqual({});
    expect(computeSectionLocks(WORKFLOWS.company, undefined, {}, null)).toEqual({});
    expect(computeSectionLocks(WORKFLOWS.company, {}, {}, null)).toEqual({});
  });

  it('locks steps whose needs key is explicitly false, unless running or already holding results', () => {
    const store = createScanStore({ persist: false });
    const data = {
      network_ranges: false,
      onprem_live_web_servers: false,
      root_domains: false,
      consolidated_root_domains: false,
      attack_surface_assets: false,
    };

    const locks = computeSectionLocks(WORKFLOWS.company, data, {}, store);
    expect(locks['live-web-servers']?.locked).toBe(true);
    expect(locks['url-workflow']?.locked).toBe(true);
    expect(locks['consolidate-root-domains']?.locked).toBe(true);
    expect(locks['wildcard-workflow']?.locked).toBe(true);
    expect(locks['cloud-assets-dns']?.locked).toBe(true);
    expect(locks['nuclei']?.locked).toBe(true);
    expect(locks['network-ranges']).toBeUndefined();
    expect(locks['attack-surface']).toBeUndefined();

    // If a tool in live-web-servers is running, it stays open
    store.publish('ip-port', {
      toolKey: 'ip-port',
      targetId: 'c1',
      sectionKey: 'company/live-web-servers',
      status: 'running',
      hasEverRun: true,
    });
    const locksWhileRunning = computeSectionLocks(WORKFLOWS.company, data, {}, store);
    expect(locksWhileRunning['live-web-servers']).toBeUndefined();

    // If a step has results of its own, it stays open even if data says false
    const locksWithResults = computeSectionLocks(
      WORKFLOWS.company,
      data,
      { mostRecentIPPortScan: { live_web_servers_found: 5 } },
      null
    );
    expect(locksWithResults['live-web-servers']).toBeUndefined();
  });

  it('walks past a locked immediate provider to find the first runnable step (1.1.1 -> 1.1 -> 1)', () => {
    const data = {
      network_ranges: false,
      onprem_live_web_servers: false,
      root_domains: false,
      consolidated_root_domains: false,
      attack_surface_assets: false,
    };
    const locks = computeSectionLocks(WORKFLOWS.company, data, {}, null);
    const urlStep = WORKFLOWS.company.sections.find((s) => s.id === 'url-workflow');
    const { runnableProvider } = resolveRunnableProvider(urlStep, WORKFLOWS.company, locks);
    expect(runnableProvider.id).toBe('network-ranges');
  });

  it('produces all four locked-page copy variants (default, raw ranges, provider running, provider ran empty)', () => {
    const liveStep = WORKFLOWS.company.sections.find((s) => s.id === 'live-web-servers');
    const locks = { 'live-web-servers': { locked: true, needsKey: 'network_ranges' } };

    // 1. Default
    const defaultCopy = computeLockedStepCopy({
      section: liveStep,
      workflow: WORKFLOWS.company,
      targetName: 'Northwind Group',
      targetData: { network_ranges: false, raw_network_ranges: false },
      sectionLocks: locks,
    });
    expect(defaultCopy.heading).toBe('Locked until there are network ranges');
    expect(defaultCopy.body).toMatch(/Northwind Group has none yet/i);
    expect(defaultCopy.ctaLabel).toBe('Open ASN and network ranges');
    expect(defaultCopy.ctaSectionId).toBe('network-ranges');
    expect(defaultCopy.waitingTools).toContain('IP/Port scan');

    // 2. Raw network ranges exist but are not consolidated yet
    const rawCopy = computeLockedStepCopy({
      section: liveStep,
      workflow: WORKFLOWS.company,
      targetName: 'Northwind Group',
      targetData: { network_ranges: false, raw_network_ranges: true },
      sectionLocks: locks,
    });
    expect(rawCopy.body).toMatch(/raw network ranges ready to consolidate/i);

    // 3. Provider currently running
    const storeRunning = createScanStore({ persist: false });
    storeRunning.publish('amass-intel', {
      toolKey: 'amass-intel',
      targetId: 'c1',
      sectionKey: 'company/network-ranges',
      status: 'running',
      hasEverRun: true,
    });
    const runningCopy = computeLockedStepCopy({
      section: liveStep,
      workflow: WORKFLOWS.company,
      targetName: 'Northwind Group',
      targetData: { network_ranges: false, raw_network_ranges: false },
      sectionLocks: locks,
      store: storeRunning,
    });
    expect(runningCopy.body).toMatch(/ASN and network ranges is running now/i);

    // 4. Provider ran and found nothing
    const storeDone = createScanStore({ persist: false });
    storeDone.publish('amass-intel', {
      toolKey: 'amass-intel',
      targetId: 'c1',
      sectionKey: 'company/network-ranges',
      status: 'completed',
      hasEverRun: true,
    });
    const emptyCopy = computeLockedStepCopy({
      section: liveStep,
      workflow: WORKFLOWS.company,
      targetName: 'Northwind Group',
      targetData: { network_ranges: false, raw_network_ranges: false },
      sectionLocks: locks,
      store: storeDone,
    });
    expect(emptyCopy.body).toMatch(/ASN and network ranges ran and found no network ranges/i);
  });

  it('diffUnlockedSections detects false -> true transitions only', () => {
    const prev = { network_ranges: false, consolidated_root_domains: false };
    const next = { network_ranges: true, consolidated_root_domains: false };
    expect(diffUnlockedSections(WORKFLOWS.company, prev, next)).toEqual(['live-web-servers']);
    expect(diffUnlockedSections(WORKFLOWS.company, null, next)).toEqual([]);
  });

  it('WorkflowPane shows LockedStepPanel with header + pager, supports Show the tools anyway, and displays UnlockBanner', () => {
    const store = createScanStore({ persist: false });
    const dismiss = vi.fn();
    const ws = {
      activeTarget: { id: 'c1', type: 'Company', scope_target: 'Northwind Group' },
      route: { view: 'workspace', workflow: 'company', sectionId: 'live-web-servers' },
      targetData: { network_ranges: false, raw_network_ranges: false },
      sectionLocks: {
        'live-web-servers': { locked: true, needsKey: 'network_ranges', railHint: 'Needs network ranges' },
      },
      freshlyUnlockedIds: ['consolidate-root-domains'],
      dismissUnlockedSection: dismiss,
      amassIntelNetworkRanges: [],
      consolidatedNetworkRanges: [],
    };

    render(
      <ScanStateProvider store={store} targetId="c1">
        <WorkspaceContext.Provider value={ws}>
          <WorkflowPane workflow={WORKFLOWS.company} />
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    );

    // Header + Pager remain visible while tool cards are replaced by LockedStepPanel
    expect(screen.getByRole('heading', { level: 1, name: /Live web servers \(on-prem\)/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 2, name: /Locked until there are network ranges/i })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open ASN and network ranges' })).toHaveAttribute('href', '#/company/network-ranges');
    expect(screen.getByRole('link', { name: /1\.1\.1 URL workflow/i })).toBeInTheDocument();

    // Unlock banner is shown for freshly unlocked section
    expect(screen.getByText(/Unlocked: Consolidate root domains/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open it' })).toHaveAttribute('href', '#/company/consolidate-root-domains');

    // "Show the tools anyway" reveals the step body for this visit
    fireEvent.click(screen.getByRole('button', { name: 'Show the tools anyway' }));
    expect(screen.queryByRole('heading', { level: 2, name: /Locked until there are network ranges/i })).toBeNull();
  });
});
