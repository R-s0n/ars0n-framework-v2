import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import consolidateAttackSurface from './consolidateAttackSurface';
import { followFQDNInvestigation, startFQDNInvestigation } from './investigateFQDNs';
import { cancelAllScanPolls } from './scanPolling';

const TARGET = { id: 't-1', type: 'Company' };
const answer = (status, body) => ({
  ok: status < 400,
  status,
  headers: { get: () => 'application/json' },
  json: async () => body,
  text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
});

describe('Consolidate and Investigate on the attack surface', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    cancelAllScanPolls();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  test('a failure reaches the caller with the reason the server gave', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => answer(500, 'Failed to create asset relationships')));
    await expect(consolidateAttackSurface(TARGET)).rejects.toThrow('Failed to create asset relationships');
    await expect(startFQDNInvestigation(TARGET)).rejects.toThrow('Failed to create asset relationships');
  });

  test('a running Investigate is followed until it ends, and a run that ended earlier is not announced', async () => {
    let status = 'running';
    vi.stubGlobal('fetch', vi.fn(async () => answer(200, { status, enriched_fqdns: 4 })));
    const setRunning = vi.fn();
    const onEnd = vi.fn();
    followFQDNInvestigation(TARGET, { setRunning, onEnd });
    await vi.advanceTimersByTimeAsync(3000);
    expect(setRunning).toHaveBeenLastCalledWith(true);
    expect(onEnd).not.toHaveBeenCalled();
    status = 'success';
    await vi.advanceTimersByTimeAsync(3000);
    expect(setRunning).toHaveBeenLastCalledWith(false);
    expect(onEnd).toHaveBeenCalledWith(expect.objectContaining({ enriched_fqdns: 4 }));

    onEnd.mockClear();
    followFQDNInvestigation(TARGET, { setRunning, onEnd });
    await vi.advanceTimersByTimeAsync(9000);
    expect(onEnd).not.toHaveBeenCalled();
  });
});
