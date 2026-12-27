import { describe, test, expect, vi, afterEach } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useAutoScanState } from './useAutoScanState';

const TARGET = { id: 't-1', type: 'Wildcard' };
const LAST_RUN = { amass: true, nuclei: true, maxConsolidatedSubdomains: 100, maxLiveWebServers: 10 };
const SAVED = { amass: false, nuclei: true, maxConsolidatedSubdomains: 900, maxLiveWebServers: 90 };

const valueOf = (value) => (typeof value === 'function' ? value() : value);

function mockServer(
  currentStep,
  session = { id: 's-1', status: 'completed', config_snapshot: LAST_RUN, steps_run: [] }
) {
  vi.stubGlobal('fetch', vi.fn(async (input) => {
    const path = String(input);
    let body = {};
    if (path.endsWith('/auto-scan-config')) body = SAVED;
    else if (path.includes('/auto-scan/sessions')) {
      body = [valueOf(session)];
    } else if (path.includes('/auto-scan-state/')) body = { current_step: valueOf(currentStep) };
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

  test.each([
    ['cancelled', 'cancelled'],
    ['error', 'failed'],
    ['completed', 'completed'],
  ])('a run that ended %s yesterday keeps that status', async (stored, shown) => {
    const session = {
      id: 's-1', status: stored, ended_at: '2020-01-01T10:00:00Z', config_snapshot: LAST_RUN,
      steps_run: ['amass'], failed_steps: { amass: 'The scan timed out.' }, error_message: '1 of 2 steps failed: Amass Enum',
    };
    mockServer('completed', session);
    const { result } = renderHook(() => useAutoScanState({ activeTarget: TARGET }));
    await waitFor(() => expect(result.current.status).toBe(shown));
    await waitFor(() => expect(amassStep(result.current).failText).toBe('Failed: The scan timed out.'));
    expect(result.current.isLive).toBe(false);
    expect(result.current.endMessage).toBe('1 of 2 steps failed: Amass Enum');
  });

  test('every step change reads the session and the cards again', async () => {
    vi.useFakeTimers();
    try {
      const server = { step: 'amass', session: { id: 's-1', status: 'running', steps_run: [], config_snapshot: LAST_RUN } };
      mockServer(() => server.step, () => server.session);
      const onRefreshTargetData = vi.fn();
      const { result } = renderHook(() => useAutoScanState({ activeTarget: TARGET, onRefreshTargetData }));
      const tick = () => act(async () => { await vi.advanceTimersByTimeAsync(3000); });
      await tick();
      expect(onRefreshTargetData).not.toHaveBeenCalled();

      server.step = 'sublist3r';
      server.session = { ...server.session, steps_run: ['amass'], failed_steps: { amass: 'The scan timed out.' } };
      await tick();
      expect(onRefreshTargetData).toHaveBeenCalledTimes(1);
      expect(amassStep(result.current).state).toBe('failed');
      expect(result.current.endMessage).toBe('');
      await tick();
      expect(onRefreshTargetData).toHaveBeenCalledTimes(1);

      // The server marks the run as ended before it closes the session.
      server.step = 'completed';
      await tick();
      expect(onRefreshTargetData).toHaveBeenCalledTimes(2);
      server.session = { ...server.session, status: 'cancelled' };
      await tick();
      expect(result.current.status).toBe('cancelled');
    } finally {
      vi.useRealTimers();
    }
  });

  test('the progress of a live run keeps using its snapshot', async () => {
    mockServer('amass');
    const { result } = renderHook(() => useAutoScanState({ activeTarget: TARGET }));
    await waitFor(() => expect(result.current.sessionId).toBe('s-1'));
    await waitFor(() => expect(amassStep(result.current).state).toBe('current'));
    expect(result.current.config).toEqual(SAVED);
  });
});
