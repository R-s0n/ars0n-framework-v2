import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { COMPANY_WORKFLOW } from './sections/companySections';
import { WILDCARD_WORKFLOW } from './sections/wildcardSections';
import { URL_WORKFLOW } from './sections/urlSections';
import { formatRecommendation, doneHeroCopy } from '../data/recommendationText';
import OverviewPane from './overview/OverviewPane';
import WorkflowPane from './WorkflowPane';
import WorkflowRail from '../shell/WorkflowRail';
import WorkflowBoardEditor from './WorkflowBoardEditor';
import { WorkspaceContext } from './WorkspaceContext';
import { TargetProgressProvider } from './useTargetProgress';
import ScanStateProvider from '../scan/ScanStateProvider';
import { createScanStore } from '../scan/scanStore';
import { ToastProvider } from '../components/ui/ToastProvider';

function buildFullProgress(wf, { percent = 100, categories = null, nextLesson = null } = {}) {
  const lessons = wf.sections.map((sec, idx) => ({
    path: sec.id,
    title: sec.title,
    category: sec.category,
    also: sec.also,
    state: percent === 100 || idx < wf.sections.length - 1 ? 'done' : 'open',
    percent: percent === 100 || idx < wf.sections.length - 1 ? 100 : 50,
    steps_done: 1,
    steps_total: 1,
    steps: [{ key: `${wf.workflow}/${sec.id}/step`, type: 'scan', state: 'done', at: '2026-12-07T10:00:00Z' }],
  }));
  return {
    target_id: 't-1',
    type: wf.type,
    percent,
    categories: categories || (wf.workflow === 'url'
      ? [{ key: 'enumeration', percent }, { key: 'testing', percent }]
      : [{ key: 'recon', percent }, { key: 'enumeration', percent }, { key: 'testing', percent }]),
    lessons_done: percent === 100 ? lessons.length : lessons.length - 1,
    lessons_total: lessons.length,
    next_lesson: nextLesson,
    lessons,
  };
}

function wrapWithProviders(ui, { ws, progress }) {
  const store = createScanStore();
  return render(
    <ToastProvider>
      <ScanStateProvider store={store}>
        <WorkspaceContext.Provider value={ws}>
          <TargetProgressProvider value={{ progress, refresh: vi.fn() }}>
            {ui}
          </TargetProgressProvider>
        </WorkspaceContext.Provider>
      </ScanStateProvider>
    </ToastProvider>
  );
}

describe('recommendationText formatting', () => {
  const now = new Date('2026-12-30T15:00:00Z');
  const days23Ago = '2026-12-07T15:00:00Z';

  test('formats skipped with missing keys vs manually skipped', () => {
    const item = {
      kind: 'skipped',
      target_id: 'c1',
      target_type: 'Company',
      target_name: 'Northwind Group',
      section: 'root-domains-api-key',
      category: 'recon',
      done_today: false,
      facts: {
        steps: [
          'company/root-domains-api-key/securitytrails-company',
          'company/root-domains-api-key/shodan-company',
        ],
      },
    };
    const missing = formatRecommendation(item, {
      ws: { activeTarget: { id: 'c1' }, needsSetupTools: new Set(['securitytrails-company', 'shodan-company']) },
      activeWorkflow: COMPANY_WORKFLOW,
      now,
    });
    expect(missing.title).toBe('Use the two sources you skipped');
    expect(missing.reason).toContain('You had no key for SecurityTrails and Shodan');
    expect(missing.cta).toBe('Open lesson 3');

    const manualSkip = formatRecommendation(item, {
      ws: { activeTarget: { id: 'c1' }, needsSetupTools: new Set() },
      activeWorkflow: COMPANY_WORKFLOW,
      now,
    });
    expect(manualSkip.reason).toContain('You skipped SecurityTrails and Shodan');
  });

  test('formats done_today, missing date, sibling, behind, and URL add_parent', () => {
    const doneToday = formatRecommendation(
      {
        kind: 'age',
        target_id: 'c1',
        target_type: 'Company',
        target_name: 'Northwind Group',
        section: 'root-domains-no-key',
        category: 'recon',
        done_today: true,
        facts: { last_run_at: '2026-12-30T12:00:00Z' },
      },
      { ws: { activeTarget: { id: 'c1' } }, activeWorkflow: COMPANY_WORKFLOW, now }
    );
    expect(doneToday.reason).toBe('You checked this again today.');

    const neverRun = formatRecommendation(
      {
        kind: 'age',
        target_id: 'u1',
        target_type: 'URL',
        target_name: 'https://shop.northwind.example',
        section: 'live-crawling',
        category: 'enumeration',
        done_today: false,
        facts: {},
      },
      { ws: { activeTarget: { id: 'u1' } }, activeWorkflow: URL_WORKFLOW, now }
    );
    expect(neverRun.reason).toBe("You haven't run this yet.");
    expect(neverRun.cta).toBe('Open lesson 4');

    const siblingUrl = formatRecommendation(
      {
        kind: 'sibling',
        target_id: 'w1',
        target_type: 'Wildcard',
        target_name: '*.northwind.example',
        section: 'url-workflow',
        category: 'recon',
        done_today: false,
        facts: { found: 8, finished: 3, waiting: 5, best_clues: 5 },
      },
      { ws: { activeTarget: { id: 'u1' } }, activeWorkflow: URL_WORKFLOW, now }
    );
    expect(siblingUrl.reason).toBe('5 of the 8 servers under *.northwind.example are waiting. The best one has 5 clues.');
    expect(siblingUrl.cta).toBe('Pick a server');

    const siblingWc = formatRecommendation(
      {
        kind: 'sibling',
        target_id: 'c1',
        target_type: 'Company',
        target_name: 'Northwind Group',
        section: 'wildcard-workflow',
        category: 'recon',
        done_today: false,
        facts: { found: 7, finished: 2, waiting: 5 },
      },
      { ws: { activeTarget: { id: 'w1' } }, activeWorkflow: WILDCARD_WORKFLOW, now }
    );
    expect(siblingWc.cta).toBe('See the other 5');

    const addParentUrl = formatRecommendation(
      {
        kind: 'add_parent',
        target_id: 'u1',
        target_type: 'URL',
        target_name: 'https://shop.northwind.example',
        section: '',
        category: 'recon',
        done_today: false,
        facts: { add_type: 'Wildcard', wildcard: '*.northwind.example' },
      },
      { ws: { activeTarget: { id: 'u1' } }, activeWorkflow: URL_WORKFLOW, now }
    );
    expect(addParentUrl.title).toBe('Look for more apps next to this one');
    expect(addParentUrl.reason.endsWith('Check first that your program allows it.')).toBe(true);

    const bfBehind = formatRecommendation(
      {
        kind: 'behind',
        target_id: 'w1',
        target_type: 'Wildcard',
        target_name: '*.northwind.example',
        section: 'brute-force',
        category: 'recon',
        done_today: false,
        facts: { count: 6, last_run_at: days23Ago, sources: ['gospider'] },
      },
      { ws: { activeTarget: { id: 'w1' } }, activeWorkflow: WILDCARD_WORKFLOW, now }
    );
    expect(bfBehind.title).toBe('Brute force again, with new words');
    expect(bfBehind.cta).toBe('Open lesson 3.1');

    expect(doneHeroCopy('URL', 'shop.northwind.example').recHeading).toBe('Where to go next');
  });
});

describe('OverviewPane at 99%, 100%, and one category only', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('at 99% shows category bars, grouped category boxes, Up next chip, and does not fetch recommendations', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({ kind: 'subdomains', scans: [] }),
    });
    const progress = buildFullProgress(WILDCARD_WORKFLOW, {
      percent: 99,
      categories: [
        { key: 'recon', percent: 100 },
        { key: 'enumeration', percent: 100 },
        { key: 'testing', percent: 90 },
      ],
      nextLesson: { path: 'nuclei', title: 'Nuclei scanning' },
    });
    const ws = {
      activeTarget: { id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' },
      targetProgress: progress,
    };

    wrapWithProviders(<OverviewPane workflow={WILDCARD_WORKFLOW} ws={ws} />, { ws, progress });

    expect(screen.queryByTestId('overview-done-hero')).toBeNull();
    expect(screen.getByTestId('overview-category-bars')).toBeTruthy();
    expect(screen.getByTestId('overview-category-groups')).toBeTruthy();
    expect(screen.getByText('5 Nuclei scanning')).toBeTruthy();
    const recCalls = fetchMock.mock.calls.filter(([u]) => String(u).includes('/recommendations'));
    expect(recCalls).toHaveLength(0);
  });

  test('at 100% replaces hero with Back to recon card, loop, recommendations, and opens lessons without starting scans', async () => {
    const navigate = vi.fn();
    const selectTarget = vi.fn();
    const handleOpen = vi.fn();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      const s = String(url);
      if (s.includes('/recommendations')) {
        return {
          ok: true,
          json: async () => ({
            items: [
              {
                kind: 'age',
                target_id: 't-1',
                target_type: 'Company',
                target_name: 'Northwind Group',
                section: 'root-domains-no-key',
                category: 'recon',
                done_today: false,
                facts: { last_run_at: '2026-12-07T10:00:00Z' },
              },
              {
                kind: 'add_parent',
                target_id: 't-1',
                target_type: 'URL',
                target_name: 'https://shop.northwind.example',
                section: '',
                category: 'recon',
                done_today: false,
                facts: { add_type: 'Wildcard', wildcard: '*.northwind.example' },
              },
            ],
          }),
        };
      }
      return { ok: true, json: async () => ({ kind: 'root_domains', scans: [] }) };
    });

    const progress = buildFullProgress(COMPANY_WORKFLOW, { percent: 100 });
    const ws = {
      activeTarget: { id: 't-1', type: 'Company', scope_target: 'Northwind Group' },
      targetProgress: progress,
      navigate,
      selectTarget,
      handleOpen,
    };

    wrapWithProviders(<OverviewPane workflow={COMPANY_WORKFLOW} ws={ws} />, { ws, progress });

    const hero = screen.getByTestId('overview-done-hero');
    expect(within(hero).getByText('Northwind Group is done for now. Go back to recon.')).toBeTruthy();
    expect(screen.getByText('What you found here')).toBeTruthy();

    await waitFor(() => {
      expect(screen.getByTestId('overview-recommendations')).toBeTruthy();
    });
    expect(screen.getByText('Where to look again')).toBeTruthy();

    fireEvent.click(within(hero).getByRole('button', { name: 'Back to recon' }));
    expect(navigate).toHaveBeenCalledWith('#/company/root-domains-no-key');

    fireEvent.click(screen.getByRole('button', { name: 'Add *.northwind.example' }));
    expect(handleOpen).toHaveBeenCalledWith({ type: 'Wildcard', inputText: '*.northwind.example' });
  });

  test('with one category only hides category bars and category lesson boxes', () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({ kind: 'subdomains', scans: [] }),
    });
    const reconOnlyWf = {
      ...WILDCARD_WORKFLOW,
      sections: WILDCARD_WORKFLOW.sections.filter((s) => s.category === 'recon'),
    };
    const progress = buildFullProgress(reconOnlyWf, {
      percent: 50,
      categories: [{ key: 'recon', percent: 50 }],
      nextLesson: { path: 'subdomain-scraping', title: 'Subdomain scraping' },
    });
    const ws = {
      activeTarget: { id: 't-1', type: 'Wildcard', scope_target: '*.northwind.example' },
      targetProgress: progress,
    };

    wrapWithProviders(<OverviewPane workflow={reconOnlyWf} ws={ws} />, { ws, progress });
    expect(screen.queryByTestId('overview-category-bars')).toBeNull();
    expect(screen.queryByTestId('overview-category-groups')).toBeNull();
  });
});

describe('WorkflowRail categories and Back to recon button', () => {
  test('renders category bars, Back to recon button outside the link, and dual icons on url-workflow', () => {
    const progress = buildFullProgress(COMPANY_WORKFLOW, { percent: 100 });
    const navigate = vi.fn();
    const ws = {
      activeTarget: { id: 't-1', type: 'Company', scope_target: 'Northwind Group' },
      targetProgress: progress,
      navigate,
    };

    wrapWithProviders(
      <WorkflowRail workflow={COMPANY_WORKFLOW} sectionId="network-ranges" ws={ws} progress={progress} />,
      { ws, progress }
    );

    const btn = screen.getByRole('button', { name: 'Back to recon' });
    expect(btn.closest('a')).toBeNull();
    fireEvent.click(btn);
    expect(navigate).toHaveBeenCalledWith('#/company/overview');

    const urlRow = screen.getByRole('link', { name: /URL workflow/i });
    expect(within(urlRow).getByText('Enumeration')).toBeTruthy();
    expect(within(urlRow).getByText('Testing')).toBeTruthy();
  });
});

describe('WorkflowPane last lesson at 100% and live-crawling prompt', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({ kind: null, items: [], steps: {} }),
    });
  });

  test('last lesson banner at 100% shows Back to recon button to overview', () => {
    const progress = buildFullProgress(COMPANY_WORKFLOW, { percent: 100 });
    const ws = {
      activeTarget: { id: 't-1', type: 'Company', scope_target: 'Northwind Group' },
      route: { sectionId: 'nuclei' },
      targetProgress: progress,
      mostRecentNucleiScan: null,
    };

    wrapWithProviders(<WorkflowPane workflow={COMPANY_WORKFLOW} />, { ws, progress });
    expect(screen.getByText('That was the last one. Northwind Group is at 100%.')).toBeTruthy();
    const cta = screen.getByRole('link', { name: 'Back to recon' });
    expect(cta.getAttribute('href')).toBe('#/company/overview');
  });

  test('live-crawling shows the re-crawl prompt sentence on top when done', () => {
    const progress = buildFullProgress(URL_WORKFLOW, { percent: 100 });
    const ws = {
      activeTarget: { id: 't-1', type: 'URL', scope_target: 'https://shop.northwind.example' },
      route: { sectionId: 'live-crawling' },
      targetProgress: progress,
    };

    wrapWithProviders(<WorkflowPane workflow={URL_WORKFLOW} />, { ws, progress });
    expect(screen.getByText('Run these again to find pages that were added.')).toBeTruthy();
  });
});
