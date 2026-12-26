import { describe, test, expect, vi, afterEach } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useAutoScanState } from './useAutoScanState';

const TARGET = { id: 't-1', type: 'Wildcard' };
const LAST_RUN = { amass: true, nuclei: true, maxConsolidatedSubdomains: 100, maxLiveWebServers: 10 };
const SAVED = { amass: false, nuclei: true, maxConsolidatedSubdomains: 900, maxLiveWebServers: 90 };

function mockServer(currentStep) {
  vi.stubGlobal('fetch', vi.fn(async (input) => {
    const path = String(input);
    let body = {};
    if (path.endsWith('/auto-scan-config')) body = SAVED;
    else if (path.includes('/auto-scan/sessions')) {
      body = [{ id: 's-1', status: 'completed', config_snapshot: LAST_RUN, steps_run: [] }];
    } else if (path.includes('/auto-scan-state/')) body = { current_step: currentStep };
    return { ok: true, status: 200, json: async () => body, text: async () => '' };
  }));
}

const amassStep = (state) => state.steps.find((s) => s.key === 'amass');

describe('useAutoScanState', () => {
  afterEach(() => vi.unstubAllGlobals());

  test('Configure and the limits use the saved configuration, not the snapshot of the last run', async () => {
    mockServer('idle');
    const { result } = renderHook(() => useAutoScanState({ activeTarget: TARGET }));
    await waitFor(() => expect(result.current.sessionId).toBe('s-1'));
    await act(async () => { await result.current.actions.openConfigure(); });

    expect(result.current.config).toEqual(SAVED);
    expect(result.current.limits.subdomains.max).toBe(900);
    expect(result.current.limits.liveServers.max).toBe(90);
    expect(amassStep(result.current).state).toBe('skipped');
  });

  test('the progress of a live run keeps using its snapshot', async () => {
    mockServer('amass');
    const { result } = renderHook(() => useAutoScanState({ activeTarget: TARGET }));
    await waitFor(() => expect(result.current.sessionId).toBe('s-1'));
    await waitFor(() => expect(amassStep(result.current).state).toBe('current'));
    expect(result.current.config).toEqual(SAVED);
  });
});
