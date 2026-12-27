import React from 'react';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act, within } from '@testing-library/react';
import { createScanStore } from '../scan/scanStore';
import ScanStateProvider from '../scan/ScanStateProvider';
import ActivityProvider from './ActivityProvider';
import ActivityDrawer, { ActivityButton } from './ActivityDrawer';
import { ToastProvider } from '../components/ui';

beforeEach(() => {
  sessionStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function renderDrawer(
  store,
  {
    activeTarget = { id: 't-1', scope_target: '*.northwind.example', type: 'Wildcard' },
    pollServer = false,
    onSelectTarget = undefined,
    onNavigateHash = undefined,
  } = {}
) {
  return render(
    <ToastProvider>
      <ScanStateProvider
        store={store}
        targetId={activeTarget?.id || null}
        targetLabel={activeTarget?.scope_target || ''}
        targetType={activeTarget?.type || ''}
      >
        <ActivityProvider
          activeTarget={activeTarget}
          pollServer={pollServer}
          onSelectTarget={onSelectTarget}
          onNavigateHash={onNavigateHash}
          hasSectionRoutes
        >
          <ActivityButton />
          <ActivityDrawer />
        </ActivityProvider>
      </ScanStateProvider>
    </ToastProvider>
  );
}

describe('ActivityButton and ActivityDrawer (BUILD-SPEC 1.14)', () => {
  test('button shows running count, opens non-modal drawer, and returns focus on Escape', async () => {
    const store = createScanStore();
    store.publish('wildfire', {
      toolKey: 'wildfire',
      targetId: '*',
      sectionKey: 'global-scans',
      status: 'running',
      runId: 'wf-1',
      startedAt: Date.now() - 60000,
      progress: { done: 3, total: 12, noun: 'Target' },
      phase: 'Target 3 of 12',
    });
    store.publish('gau', {
      toolKey: 'gau',
      targetId: 't-1',
      sectionKey: 'wildcard/subdomain-scraping',
      status: 'running',
      runId: 'g-1',
      startedAt: Date.now() - 120000,
      phase: 'Archive 3 of 4',
    });
    store.publish('amass-intel', {
      toolKey: 'amass-intel',
      targetId: 't-1',
      sectionKey: 'company/network-ranges',
      status: 'running',
      runId: 'ai-1',
      startedAt: Date.now() - 30000,
    });

    renderDrawer(store);

    const btn = screen.getByRole('button', { name: 'Activity, 3 running' });
    expect(btn).toHaveAttribute('aria-expanded', 'false');
    expect(btn).toHaveAttribute('aria-controls', 'af-activity-drawer');

    fireEvent.click(btn);
    expect(btn).toHaveAttribute('aria-expanded', 'true');

    const drawer = document.getElementById('af-activity-drawer');
    expect(drawer).toBeInTheDocument();
    expect(drawer.tagName).toBe('ASIDE');
    expect(within(drawer).getByText('3 running \u00b7 *.northwind.example and global runs')).toBeInTheDocument();

    // Global group appears before active target group
    const captions = [...drawer.querySelectorAll('.af-activity-grp-cap')].map((el) => el.textContent);
    expect(captions[0]).toContain('Global');
    expect(captions[1]).toContain('*.northwind.example');

    // Cancel appears on Wildfire, GAU, and Amass Intel (unified cancel routes, 5c)
    const gauRow = drawer.querySelector('[data-job-key="gau"]');
    const amassIntelRow = drawer.querySelector('[data-job-key="amass-intel"]');
    expect(within(gauRow).getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
    expect(within(amassIntelRow).getByRole('button', { name: 'Cancel' })).toBeInTheDocument();

    // Clicking Cancel on >60s GAU run opens InlineConfirm with discard copy
    fireEvent.click(within(gauRow).getByRole('button', { name: 'Cancel' }));
    expect(within(gauRow).getByText('Cancel GAU?')).toBeInTheDocument();
    expect(within(gauRow).getByRole('button', { name: 'Keep running' })).toBeInTheDocument();

    // Phase 7 and PR 5d elements are absent in Area 1b
    expect(within(drawer).queryByText(/Needs your OK/i)).not.toBeInTheDocument();
    expect(within(drawer).queryByText(/Started by AI agent/i)).not.toBeInTheDocument();

    // Escape closes the drawer
    fireEvent.keyDown(drawer, { key: 'Escape' });
    expect(document.getElementById('af-activity-drawer')).not.toBeInTheDocument();
  });

  test('empty state shows Nothing is running', () => {
    const store = createScanStore();
    renderDrawer(store);

    const btn = screen.getByRole('button', { name: 'Activity, nothing running' });
    fireEvent.click(btn);
    expect(screen.getByText('Nothing is running')).toBeInTheDocument();
    expect(screen.getByText('Scans you start show here with a live clock and a Cancel link.')).toBeInTheDocument();
  });

  test('group overflow collapses above 5 rows and expands on Show more', () => {
    const store = createScanStore();
    const keys = ['amass', 'sublist3r', 'assetfinder', 'gau', 'ctl', 'subfinder', 'httpx'];
    keys.forEach((key, idx) => {
      store.publish(key, {
        toolKey: key,
        targetId: 't-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'running',
        runId: `r-${idx}`,
        startedAt: Date.now() - 10000,
      });
    });

    renderDrawer(store);
    fireEvent.click(screen.getByRole('button', { name: 'Activity, 7 running' }));
    const drawer = document.getElementById('af-activity-drawer');
    expect(drawer.querySelectorAll('.af-activity-job')).toHaveLength(5);

    fireEvent.click(within(drawer).getByRole('button', { name: 'Show 2 more' }));
    expect(drawer.querySelectorAll('.af-activity-job')).toHaveLength(7);
  });

  test('3+ completions within 10s render as one coalesced finished row with Show all N', () => {
    vi.useFakeTimers();
    const now = new Date('2026-12-21T12:00:00Z').getTime();
    vi.setSystemTime(now);
    const store = createScanStore();

    renderDrawer(store);

    ['subfinder', 'assetfinder', 'gau'].forEach((key, idx) => {
      act(() => {
        store.publish(key, {
          toolKey: key,
          targetId: 't-1',
          sectionKey: 'wildcard/subdomain-scraping',
          status: 'running',
          runId: `r-${idx}`,
          startedAt: now,
        });
      });
      act(() => {
        vi.advanceTimersByTime(1000);
        store.publish(key, {
          toolKey: key,
          targetId: 't-1',
          sectionKey: 'wildcard/subdomain-scraping',
          status: 'completed',
          runId: `r-${idx}`,
          startedAt: now,
          finishedAt: Date.now(),
          resultCount: 10 + idx,
          resultNoun: 'subdomains',
        });
      });
    });

    fireEvent.click(screen.getByRole('button', { name: 'Activity, nothing running' }));
    const drawer = document.getElementById('af-activity-drawer');
    expect(within(drawer).getByText('Finished in the last 10 minutes')).toBeInTheDocument();
    expect(within(drawer).getByText('3 scans finished')).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole('button', { name: 'Show all 3' }));
    expect(within(drawer).getByText('Subfinder')).toBeInTheDocument();
    expect(within(drawer).getByText('Assetfinder')).toBeInTheDocument();
    expect(within(drawer).getByText('GAU')).toBeInTheDocument();
  });

  test('5d polls GET /api/activity, shows collapsed other-target group, Started by AI agent, and Switch to target', async () => {
    const onSelectTarget = vi.fn();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({
        server_time: '2026-12-26T10:00:00Z',
        window_seconds: 600,
        poll_after_ms: 3000,
        running_count: 1,
        needs_ok_count: 0,
        items: [
          {
            key: 'gau_url:r-99',
            kind: 'gau_url',
            tool: 'gau',
            label: 'GAU',
            workflow: 'url',
            section: 'url/archive-js-mining',
            run_id: 'r-99',
            scope_target: { id: 't-2', name: 'https://app.other.example', type: 'URL', restricted: false },
            started_by: { via: 'mcp', user_id: 'u1', name: 'Owner', you: true },
            state: 'running',
            started_at: '2026-12-26T09:59:00Z',
            progress: { done: 1, total: 4, unit: 'archive', label: 'Archive 1 of 4', item: 'app.other.example' },
            cancel: { allowed: true, method: 'POST', url: '/api/scans/gau_url/r-99/cancel', stops: 'now', results: 'kept' },
          },
          {
            key: 'katana_url:r-88',
            kind: 'katana_url',
            tool: 'katana',
            label: 'Katana',
            workflow: 'url',
            section: 'url/live-crawling',
            run_id: 'r-88',
            scope_target: { id: 't-2', name: 'https://app.other.example', type: 'URL', restricted: false },
            started_by: { via: 'browser', user_id: 'u1', name: 'Owner', you: true },
            state: 'cancelled',
            started_at: '2026-12-26T09:55:00Z',
            finished_at: '2026-12-26T09:56:40Z',
            result: { count: 22, noun: 'endpoints' },
            stop: { by: 'user', you: true, name: 'Owner', reason: null, detail: null, results: 'kept' },
            cancel: { allowed: false, reason: 'finished', stops: 'now', results: 'kept' },
          },
        ],
      }),
    });

    const store = createScanStore();
    renderDrawer(store, { pollServer: true, onSelectTarget });

    const btn = await screen.findByRole('button', { name: 'Activity, 1 running' });
    expect(fetchMock).toHaveBeenCalledWith('/api/activity?window_seconds=600&include_finished=true');
    fireEvent.click(btn);

    const drawer = document.getElementById('af-activity-drawer');
    // Other target group starts collapsed with count and Switch to target
    expect(within(drawer).getByText('https://app.other.example')).toBeInTheDocument();
    expect(within(drawer).queryByText('Started by AI agent')).not.toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole('button', { name: 'Expand https://app.other.example' }));
    expect(within(drawer).getByText('Started by AI agent')).toBeInTheDocument();
    expect(within(drawer).getByText('Cancelled by you after 1m 40s \u00b7 22 endpoints kept')).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole('button', { name: 'Switch to target' }));
    expect(onSelectTarget).toHaveBeenCalledWith({ id: 't-2' }, null);
  });

  test('5d fetches GET /api/scans/{kind}/{runId}/state on terminal transition and enriches stop metadata', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({
        item: {
          key: 'subfinder:sf-77',
          kind: 'subfinder',
          run_id: 'sf-77',
          state: 'cancelled',
          started_by: { via: 'mcp', user_id: 'u1', name: 'Owner', you: true },
          stop: { by: 'agent', you: false, name: 'Owner', reason: null, detail: null, results: 'discarded' },
          result: null,
        },
      }),
    });

    const store = createScanStore();
    renderDrawer(store, { pollServer: false });

    act(() => {
      store.publish('subfinder', {
        toolKey: 'subfinder',
        targetId: 't-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'running',
        runId: 'sf-77',
        startedAt: Date.now() - 10000,
      });
    });

    await act(async () => {
      store.publish('subfinder', {
        toolKey: 'subfinder',
        targetId: 't-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'cancelled',
        runId: 'sf-77',
        startedAt: Date.now() - 10000,
        finishedAt: Date.now(),
      });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(fetchMock).toHaveBeenCalledWith('/api/scans/subfinder/sf-77/state');
    expect(store.get('subfinder').stop).toMatchObject({
      actor: 'agent',
      results: 'discarded',
    });
  });
});
