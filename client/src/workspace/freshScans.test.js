import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  duplicateDayKeys,
  formatFreshCountTitle,
  formatFreshDate,
  formatFreshStepBadge,
  isAtLeast24HoursAgo,
  nextLessonForFreshRound,
} from '../utils/freshDates';
import AssetListModal from '../modals/AssetListModal';
import AssetHistoryChart from './overview/AssetHistoryChart';
import { ToastProvider } from '../components/ui/ToastProvider';
import ScanStateProvider from '../scan/ScanStateProvider';
import { createScanStore } from '../scan/scanStore';
import ActivityProvider from '../shell/ActivityProvider';
import ActivityDrawer, { ActivityButton } from '../shell/ActivityDrawer';
import NestedWorkflowStepBody from './shared/NestedWorkflowStepBody';
import { WorkspaceContext } from './WorkspaceContext';
import { TargetProgressProvider } from './useTargetProgress';
import { LessonStepProvider } from '../contexts/LessonStepContext';
import ToolCard from '../components/ui/ToolCard';

describe('freshDates helpers', () => {
  test('formats today, yesterday, date, and adds time when two scans share a local day', () => {
    const now = new Date(2026, 11, 30, 15, 0, 0);
    const sameDayMorning = new Date(2026, 11, 30, 9, 15, 0);
    const sameDayAfternoon = new Date(2026, 11, 30, 14, 20, 0);
    const yest = new Date(2026, 11, 29, 10, 0, 0);
    const earlier = new Date(2026, 11, 7, 10, 0, 0);

    expect(formatFreshDate(sameDayMorning, { now })).toBe('today');
    expect(formatFreshDate(yest, { now })).toBe('yesterday');
    expect(formatFreshDate(earlier, { now })).toBe('7 December');
    expect(formatFreshDate(earlier, { now, short: true })).toBe('7 Dec');

    const dups = duplicateDayKeys([sameDayMorning, sameDayAfternoon, earlier]);
    expect(dups.size).toBe(1);
    expect(formatFreshDate(sameDayMorning, { now, includeTime: true })).toContain('today, ');

    expect(isAtLeast24HoursAgo(earlier, now)).toBe(true);
    expect(isAtLeast24HoursAgo(sameDayMorning, now)).toBe(false);
  });

  test('formats count titles, step badges, and next lesson skipping missing custom lessons', () => {
    expect(formatFreshCountTitle('subdomains', 2, 0)).toBe('2 new subdomains');
    expect(formatFreshCountTitle('subdomains', 1, 1)).toBe('1 new subdomain, 1 is back');
    expect(formatFreshStepBadge(2, 0)).toBe('2 new');
    expect(formatFreshStepBadge(1, 1)).toBe('1 new, 1 back');

    const fullWildcard = [
      { id: 'subdomain-scraping', title: 'Subdomain scraping' },
      { id: 'consolidate-round-1', title: 'Consolidate and probe, round 1' },
      { id: 'brute-force', title: 'Brute force' },
      { id: 'consolidate-round-2', title: 'Consolidate and probe, round 2' },
    ];
    expect(nextLessonForFreshRound('subdomains', 'brute-force', false, fullWildcard)?.id).toBe(
      'consolidate-round-2'
    );
    // Custom workflow without consolidate-round-2 falls back to consolidate-round-1.
    const trimmed = fullWildcard.filter((s) => s.id !== 'consolidate-round-2');
    expect(nextLessonForFreshRound('subdomains', 'brute-force', false, trimmed)?.id).toBe(
      'consolidate-round-1'
    );
    // Custom workflow with neither returns null.
    expect(nextLessonForFreshRound('subdomains', 'brute-force', false, [{ id: 'brute-force' }])).toBeNull();
  });
});

describe('AssetListModal', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  test('renders tabs, 6-scan boxes, expandable story, and Gone groups', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      const s = String(url);
      if (s.includes('view=gone')) {
        return {
          ok: true,
          json: async () => ({
            newest: '2026-12-30T14:00:00Z',
            compared_with: '2026-12-07T09:00:00Z',
            counts: { now: 2, new: 1, back: 1, gone: 2, gone_since_last: 1 },
            scans: ['2026-11-01T10:00:00Z', '2026-12-07T09:00:00Z', '2026-12-30T14:00:00Z'],
            total: 2,
            items: [
              {
                item: 'https://legacy.northwind.example',
                label: 'https://legacy.northwind.example',
                tag: 'gone',
                gone_since_last: true,
                first_found: '2026-11-01T10:00:00Z',
                last_found: '2026-12-07T09:00:00Z',
                gone_since: '2026-12-30T14:00:00Z',
                found_by: ['httpx'],
                in_scans: [true, true, false],
                target_id: 'u-legacy',
                last_answer: { status: 200, title: 'Legacy Portal', ip: '203.0.113.10' },
              },
              {
                item: 'https://older.northwind.example',
                label: 'https://older.northwind.example',
                tag: 'gone',
                gone_since_last: false,
                first_found: '2026-11-01T10:00:00Z',
                last_found: '2026-11-01T10:00:00Z',
                gone_since: '2026-12-07T09:00:00Z',
                found_by: ['httpx'],
                in_scans: [true, false, false],
              },
            ],
          }),
        };
      }
      return {
        ok: true,
        json: async () => ({
          newest: '2026-12-30T14:00:00Z',
          compared_with: '2026-12-07T09:00:00Z',
          counts: { now: 2, new: 1, back: 1, gone: 2, gone_since_last: 1 },
          scans: ['2026-11-01T10:00:00Z', '2026-12-07T09:00:00Z', '2026-12-30T14:00:00Z'],
          total: 2,
          items: [
            {
              item: 'https://pay-beta.northwind.example',
              label: 'https://pay-beta.northwind.example',
              tag: 'new',
              first_found: '2026-12-30T14:00:00Z',
              last_found: '2026-12-30T14:00:00Z',
              found_by: ['httpx', 'subfinder'],
              in_scans: [false, false, true],
              last_answer: { status: 200, title: 'Northwind Pay beta', ip: '203.0.113.41' },
            },
            {
              item: 'https://portal.northwind.example',
              label: 'https://portal.northwind.example',
              tag: 'back',
              first_found: '2026-11-01T10:00:00Z',
              last_found: '2026-12-30T14:00:00Z',
              removed_at: '2026-11-09T10:00:00Z',
              found_by: ['httpx'],
              in_scans: [true, false, true],
              target_id: 'u-1',
              percent: 45,
            },
          ],
        }),
      };
    });

    const onOpenTarget = vi.fn();
    render(
      <ToastProvider>
        <AssetListModal
          show
          onHide={vi.fn()}
          target={{ id: 'w-1', type: 'Wildcard', scope_target: '*.northwind.example' }}
          initialKind="web_servers"
          initialView="now"
          onOpenTarget={onOpenTarget}
        />
      </ToastProvider>
    );

    await screen.findByText('https://pay-beta.northwind.example');
    expect(screen.getByText('2 tools')).toBeInTheDocument();
    expect(screen.getByText('45%')).toBeInTheDocument();

    // Expand the "back" row to verify the trimmed-then-returned story.
    fireEvent.click(screen.getByRole('button', { name: /Show history for https:\/\/portal\.northwind\.example/i }));
    expect(await screen.findByText(/You took this out on/i)).toBeInTheDocument();

    // Switch to Gone tab and confirm split into "Since the last scan" and "Earlier".
    fireEvent.click(screen.getByRole('button', { name: /Gone/i }));
    expect(await screen.findByText('Since the last scan (1)')).toBeInTheDocument();
    expect(screen.getByText('Earlier (1)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Show history for https:\/\/legacy\.northwind\.example/i }));
    expect(
      await screen.findByText(/Your URL workflow, notes and results are kept/i)
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalled();
  });
});

describe('AssetHistoryChart', () => {
  afterEach(() => vi.restoreAllMocks());

  test('renders 1-scan empty message and interactive bars for multiple scans', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        kind: 'subdomains',
        scans: [{ taken_at: '2026-12-30T10:00:00Z', total: 42, new: 0, back: 0, gone: 0 }],
      }),
    });

    const { rerender } = render(
      <AssetHistoryChart targetId="w-1" targetType="Wildcard" onOpenAssetList={vi.fn()} refreshKey={1} />
    );
    expect(await screen.findByText(/From the next one on, you'll see here what changed/i)).toBeInTheDocument();

    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        kind: 'subdomains',
        scans: [
          { taken_at: '2026-11-10T10:00:00Z', total: 40, new: 0, back: 0, gone: 0 },
          {
            taken_at: '2026-12-07T10:00:00Z',
            total: 43,
            new: 4,
            back: 0,
            gone: 1,
            new_items: ['api.northwind.example'],
            gone_items: ['old.northwind.example'],
          },
        ],
      }),
    });

    const onOpen = vi.fn();
    rerender(
      <AssetHistoryChart targetId="w-1" targetType="Wildcard" onOpenAssetList={onOpen} refreshKey={2} />
    );
    expect(await screen.findByText('api.northwind.example')).toBeInTheDocument();
    expect(screen.getByText('old.northwind.example')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Open the full list' }));
    expect(onOpen).toHaveBeenCalledWith({ kind: 'subdomains', view: 'now' });
  });
});

describe('ScanStateProvider fresh finds pop-up & Activity unread count', () => {
  afterEach(() => vi.restoreAllMocks());

  test('shows persistent coalescing pop-up even when card is visible and clears Activity unread on drawer open', async () => {
    let merged = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      const s = String(url);
      if (s.includes('/asset-changes')) {
        return {
          ok: true,
          json: async () => ({
            kind: 'subdomains',
            new: 2,
            back: 0,
            gone: 0,
            all_ran: false,
            merged,
            items: [
              { item: 'pay-beta.northwind.example', label: 'pay-beta.northwind.example', tag: 'new', found_by: ['subfinder'] },
              { item: 'sso-stage.northwind.example', label: 'sso-stage.northwind.example', tag: 'new', found_by: ['subfinder', 'assetfinder'] },
            ],
            steps: {
              'wildcard/subdomain-scraping/subfinder': { new: 2, back: 0 },
              'wildcard/subdomain-scraping/assetfinder': { new: 1, back: 0 },
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    const store = createScanStore({ persist: false });
    const recordRef = { current: null };
    const onOpenAssetList = vi.fn();
    const onNavigateSection = vi.fn();

    render(
      <ToastProvider>
        <ScanStateProvider
          onNavigateSection={onNavigateSection}
          store={store}
          targetId="w-1"
          targetLabel="*.northwind.example"
          targetType="Wildcard"
          onOpenAssetList={onOpenAssetList}
          onFreshFinds={(evt) => recordRef.current?.(evt)}
        >
          <ActivityProvider
            activeTarget={{ id: 'w-1', type: 'Wildcard', scope_target: '*.northwind.example' }}
            pollServer={false}
            recordFreshFindsRef={recordRef}
          >
            <ActivityButton />
            <ActivityDrawer />
          </ActivityProvider>
        </ScanStateProvider>
      </ToastProvider>
    );

    // Mark subfinder visible so usual toast wouldn't even fire; fresh pop-up MUST still appear.
    store.setVisible('subfinder', true);
    act(() => {
      store.publish('subfinder', {
        toolKey: 'subfinder',
        targetId: 'w-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'running',
        runId: 'r-1',
      });
    });
    act(() => {
      store.publish('subfinder', {
        toolKey: 'subfinder',
        targetId: 'w-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'completed',
        runId: 'r-1',
      });
    });

    const popup = await screen.findByTestId('fresh-finds-popup');
    expect(within(popup).getByText('2 new subdomains')).toBeInTheDocument();
    expect(within(popup).getByText('Subfinder just finished')).toBeInTheDocument();
    expect(within(popup).getByText('pay-beta.northwind.example')).toBeInTheDocument();

    // Activity button shows unread "2 new" until drawer opens.
    const actBtn = screen.getByRole('button', { name: /Activity.*2 new/i });
    expect(actBtn).toBeInTheDocument();
    fireEvent.click(actBtn);
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /Activity.*2 new/i })).not.toBeInTheDocument();
    });

    // Not consolidated yet, so the list doesn't have them. The link goes to the lesson that shows them.
    fireEvent.click(within(popup).getByRole('button', { name: 'Show in the lesson' }));
    expect(onNavigateSection).toHaveBeenCalledWith('wildcard/subdomain-scraping');
    expect(onOpenAssetList).not.toHaveBeenCalled();
    expect(screen.queryByTestId('fresh-finds-popup')).not.toBeInTheDocument();

    // Consolidated: the list has them.
    merged = true;
    for (const status of ['running', 'completed']) {
      act(() => {
        store.publish('subfinder', {
          toolKey: 'subfinder',
          targetId: 'w-1',
          sectionKey: 'wildcard/subdomain-scraping',
          status,
          runId: 'r-2',
        });
      });
    }
    fireEvent.click(
      within(await screen.findByTestId('fresh-finds-popup')).getByRole('button', { name: 'Show in the list' })
    );
    expect(onOpenAssetList).toHaveBeenCalledWith({ kind: 'subdomains', view: 'new' });
  });
});

describe('ToolCard stale 24h Run again and fresh hit marks', () => {
  test('shows visible Run again on 24h-old done step and highlights fresh hit row', () => {
    const oldAt = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    const onRun = vi.fn();
    const stepKey = 'wildcard/subdomain-scraping/subfinder';
    const baseStep = { key: stepKey, type: 'scan', state: 'done', at: oldAt, displayNum: 1 };

    const { rerender } = render(
      <LessonStepProvider
        value={{
          active: true,
          workflowKey: 'wildcard',
          sectionId: 'subdomain-scraping',
          stepsByKey: new Map([[stepKey, baseStep]]),
          stepsByTool: new Map([['subfinder', baseStep]]),
          nextStepKey: null,
          assetChanges: null,
          setMark: vi.fn(),
        }}
      >
        <ToolCard
          cardKey={stepKey}
          toolKey="subfinder"
          title="Subfinder"
          metrics={[{ label: 'subdomains', value: 52 }]}
          actions={{ primary: { label: 'Scan', onClick: onRun } }}
        />
      </LessonStepProvider>
    );

    expect(screen.getByText(/Last run .*52 subdomains/i)).toBeInTheDocument();
    const runAgainBtn = screen.getByRole('button', { name: 'Run again' });
    fireEvent.click(runAgainBtn);
    expect(onRun).toHaveBeenCalledTimes(1);

    // After fresh run finds 2 new items, row shows "Just now." and solid "2 new" mark.
    rerender(
      <LessonStepProvider
        value={{
          active: true,
          workflowKey: 'wildcard',
          sectionId: 'subdomain-scraping',
          stepsByKey: new Map([[stepKey, baseStep]]),
          stepsByTool: new Map([['subfinder', baseStep]]),
          nextStepKey: null,
          assetChanges: {
            kind: 'subdomains',
            steps: { [stepKey]: { new: 2, back: 0 } },
          },
          setMark: vi.fn(),
        }}
      >
        <ToolCard
          cardKey={stepKey}
          toolKey="subfinder"
          title="Subfinder"
          metrics={[{ label: 'subdomains', value: 54 }]}
          actions={{ primary: { label: 'Scan', onClick: onRun } }}
        />
      </LessonStepProvider>
    );

    expect(screen.getByText(/Just now\./i)).toBeInTheDocument();
    expect(screen.getByText('2 new')).toBeInTheDocument();
  });
});

describe('NestedWorkflowStepBody fresh tags and Gone group', () => {
  afterEach(() => vi.restoreAllMocks());

  test('puts New targets on top and Gone targets in closed Not there any more group', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        items: [
          {
            item_key: 'old.northwind.example',
            name: '*.old.northwind.example',
            status: 'in_progress',
            percent: 50,
            target_id: 'w-old',
          },
          {
            item_key: 'fresh.northwind.example',
            name: '*.fresh.northwind.example',
            status: 'not_added',
            percent: 0,
            tag: 'new',
          },
          {
            item_key: 'retired.northwind.example',
            name: '*.retired.northwind.example',
            status: 'in_progress',
            percent: 60,
            target_id: 'w-ret',
            gone: true,
            tag: 'gone',
          },
        ],
      }),
    });

    const ws = {
      activeTarget: { id: 'c-1', type: 'Company', scope_target: 'Northwind Group' },
      scopeTargets: [],
      route: { sectionId: 'wildcard-workflow' },
    };

    render(
      <WorkspaceContext.Provider value={ws}>
        <TargetProgressProvider value={{ progress: null }}>
          <NestedWorkflowStepBody
            ws={ws}
            childType="Wildcard"
            sectionId="wildcard-workflow"
          />
        </TargetProgressProvider>
      </WorkspaceContext.Provider>
    );

    const mainList = await screen.findByRole('list', { name: 'wildcard targets' });
    const rows = within(mainList).getAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText('*.fresh.northwind.example')).toBeInTheDocument();
    expect(within(rows[0]).getByText('New')).toBeInTheDocument();
    expect(within(rows[1]).getByText('*.old.northwind.example')).toBeInTheDocument();

    // Gone target is in its closed group at the bottom AND has a Gone filter tab.
    const goneGroup = screen.getByTestId('nested-gone-group');
    expect(goneGroup).not.toHaveAttribute('open');
    expect(within(goneGroup).getByText('Not there any more (1)')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Gone 1/i })).toBeInTheDocument();
  });
});
