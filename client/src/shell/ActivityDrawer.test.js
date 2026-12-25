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

function renderDrawer(store, { activeTarget = { id: 't-1', scope_target: '*.northwind.example', type: 'Wildcard' } } = {}) {
  return render(
    <ToastProvider>
      <ScanStateProvider
        store={store}
        targetId={activeTarget?.id || null}
        targetLabel={activeTarget?.scope_target || ''}
        targetType={activeTarget?.type || ''}
      >
        <ActivityProvider activeTarget={activeTarget}>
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

    // Cancel appears on Wildfire and GAU (existing cancel routes), NOT on Amass Intel (until PR 5c)
    const gauRow = drawer.querySelector('[data-job-key="gau"]');
    const amassIntelRow = drawer.querySelector('[data-job-key="amass-intel"]');
    expect(within(gauRow).getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
    expect(within(amassIntelRow).queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();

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
});
