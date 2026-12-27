import React from 'react';
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { WorkspaceContext } from './WorkspaceContext';
import GlobalScansPage from './GlobalScansPage';

const target = (id) => ({ id, type: 'Wildcard', scope_target: `*.${id}.example` });
const OPEN = target('open');
const SCANNED = target('scanned');
const servers = (n) => Array.from({ length: n }, (_, i) => `{"n":${i}}`).join('\n');

// The open target has a finished scan with other numbers than the one the queue is on.
const openTarget = {
  autoScanCurrentStep: 'nuclei',
  consolidatedCount: 999,
  mostRecentHttpxScan: { result: { String: servers(77), Valid: true } },
};

describe('Global scans', () => {
  let step;
  let subdomains;

  beforeEach(() => {
    vi.useFakeTimers();
    step = 'completed';
    subdomains = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const json = (body) => ({ ok: true, status: 200, json: async () => body });
      const scanned = url.includes('/scanned');
      if (url.includes('/auto-scan-state/')) return json({ current_step: scanned ? step : 'completed' });
      if (url.includes('/consolidated-subdomains/')) return json({ count: scanned ? subdomains : 999 });
      if (url.includes('/scans/httpx')) {
        return json({
          scans: scanned
            ? [
              { status: 'running', result: '', created_at: '2026-12-02T10:00:00Z' },
              { status: 'success', result: servers(3), created_at: '2026-12-01T10:00:00Z' },
            ]
            : [{ status: 'success', result: servers(77), created_at: '2026-12-01T10:00:00Z' }],
        });
      }
      if (url.includes('/scans/nuclei')) return json([]);
      return json({ maxConsolidatedSubdomains: 2500, maxLiveWebServers: 500 });
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const pass = (ms) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  const metric = (label) => screen.getByText(label).closest('.af-stat');
  const statusLine = () => document.querySelector('.af-global-status-line');

  test.each([
    ['Wildfire', {
      isWildfireRunning: true,
      wildfireProgress: { targets: [SCANNED], totalTargets: 1, currentIndex: 0, currentTarget: SCANNED, startedAt: 0 },
    }],
    ['Slowburn', {
      isSlowburnRunning: true,
      slowburnProgress: { currentProgram: 'example', currentTarget: SCANNED.scope_target, currentTargetId: SCANNED.id, startedAt: 0, log: [] },
    }],
  ])('%s shows the step and the numbers of the scanned target, not of the open one', async (name, queue) => {
    const workspace = { scopeTargets: [OPEN, SCANNED], activeTarget: OPEN, ...openTarget, ...queue };
    render(
      <WorkspaceContext.Provider value={workspace}>
        <GlobalScansPage />
      </WorkspaceContext.Provider>
    );
    await pass(100);
    // The state is still the one of the run before this one.
    expect(statusLine()).toHaveTextContent('Starting');

    step = 'gospider';
    subdomains = 12;
    await pass(3000);
    expect(statusLine()).toHaveTextContent('GoSpider');
    expect(statusLine()).not.toHaveTextContent('Nuclei');
    expect(metric('Subdomains on this target')).toHaveTextContent('12 / 2,500');
    expect(metric('Live web servers')).toHaveTextContent('3 / 500');
  });
});
