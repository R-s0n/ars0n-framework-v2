import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { cancelAllScanPolls, leaveTarget, targetFetch } from './scanPolling';
import monitorKatanaURL, { monitorActiveScan as katanaURL } from './monitorKatanaURLScanStatus';
import { monitorActiveScan as gauURL } from './monitorGAUURLScanStatus';
import { monitorActiveScan as waybackURLs } from './monitorWaybackURLsScanStatus';
import { monitorActiveScan as linkFinderURL } from './monitorLinkFinderURLScanStatus';
import { monitorActiveScan as ffufURL } from './monitorFFUFURLScanStatus';
import { monitorActiveScan as goSpiderURL } from './monitorGoSpiderURLScanStatus';
import { monitorActiveScan as katanaCompany } from './monitorKatanaCompanyScanStatus';
import amassEnumCompany from './monitorAmassEnumCompanyScanStatus';
import monitorIPPort from './monitorIPPortScanStatus';
import monitorNuclei from './monitorNucleiScanStatus';
import fetchIPPortScans from './fetchIPPortScans';
import { monitorProbeRun } from './monitorWAFProbeScanStatus';

const TARGET = { id: 't-1', type: 'URL' };

// Answers every status request with the row's current status, and every list request with that row.
function mockScan(status) {
  const scan = { scan_id: 's-1', status, created_at: '2026-12-26T10:00:00Z' };
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => ({
    ok: true,
    json: async () => (String(url).includes('/scopetarget/') ? [{ ...scan }] : { ...scan }),
  }));
  return scan;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  cancelAllScanPolls();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const POLLERS = [
  ['Katana', katanaURL],
  ['GAU', gauURL],
  ['Waybackurls', waybackURLs],
  ['LinkFinder', linkFinderURL],
  ['ffuf', ffufURL],
  ['GoSpider', goSpiderURL],
  [
    'Katana Company',
    (id, setIs, setScans, setScan, setStatus, target) =>
      katanaCompany(id, setIs, setScans, setScan, setStatus, null, target),
  ],
  [
    'Amass Enum Company',
    (id, setIs, setScans, setScan, setStatus, target) =>
      amassEnumCompany(id, setIs, setScans, setScan, setStatus, null, target),
  ],
];

describe('scan pollers', () => {
  test.each(POLLERS)('%s publishes the live row and stops on a cancelled or interrupted scan', async (_name, poll) => {
    for (const finalStatus of ['cancelled', 'interrupted']) {
      const scan = mockScan('running');
      const setIsScanning = vi.fn();
      const setScan = vi.fn();
      poll('s-1', setIsScanning, vi.fn(), setScan, vi.fn(), TARGET);
      await vi.advanceTimersByTimeAsync(5000);
      expect(setScan).toHaveBeenCalledWith(expect.objectContaining({ scan_id: 's-1', status: 'running' }));
      expect(setIsScanning).not.toHaveBeenCalledWith(false);

      scan.status = finalStatus;
      await vi.advanceTimersByTimeAsync(5000);
      expect(setIsScanning).toHaveBeenLastCalledWith(false);
      const calls = fetch.mock.calls.length;
      await vi.advanceTimersByTimeAsync(60000);
      expect(fetch).toHaveBeenCalledTimes(calls);
    }
  });

  test.each(['pending', 'running', 'discovering_ips', 'port_scanning'])(
    'IP/Port keeps polling on %s and completes on cancelled',
    async (liveStatus) => {
      const scan = mockScan(liveStatus);
      const onUpdate = vi.fn();
      const onComplete = vi.fn();
      const onError = vi.fn();
      monitorIPPort('s-1', onUpdate, onComplete, onError);
      await vi.advanceTimersByTimeAsync(9500);
      expect(onUpdate).toHaveBeenCalledTimes(4);
      expect(onUpdate).toHaveBeenLastCalledWith(expect.objectContaining({ scan_id: 's-1' }));
      expect(onComplete).not.toHaveBeenCalled();

      scan.status = 'cancelled';
      await vi.advanceTimersByTimeAsync(60000);
      expect(onComplete).toHaveBeenCalledTimes(1);
      expect(onError).not.toHaveBeenCalled();
      expect(fetch).toHaveBeenCalledTimes(5);
    }
  );

  test('IP/Port tries again after a failed request instead of leaving the card on Running', async () => {
    const scan = mockScan('running');
    const onComplete = vi.fn();
    monitorIPPort('s-1', vi.fn(), onComplete, vi.fn());
    await vi.advanceTimersByTimeAsync(10);
    fetch.mockRejectedValueOnce(new Error('network'));
    scan.status = 'success';
    await vi.advanceTimersByTimeAsync(10000);
    expect(onComplete).toHaveBeenCalledTimes(1);
  });

  test('Nuclei publishes the live row while the scan runs', async () => {
    mockScan('running');
    const setScan = vi.fn();
    const setIsScanning = vi.fn();
    monitorNuclei('s-1', setIsScanning, vi.fn(), vi.fn(), setScan, 't-1', vi.fn());
    await vi.advanceTimersByTimeAsync(10);
    expect(setScan).toHaveBeenCalledWith(expect.objectContaining({ scan_id: 's-1', status: 'running' }));
    expect(setIsScanning).not.toHaveBeenCalled();
  });

  test('a scan found running on load is followed until it is cancelled', async () => {
    const scan = mockScan('running');
    const setIsScanning = vi.fn();
    await monitorKatanaURL(TARGET, vi.fn(), vi.fn(), setIsScanning, vi.fn());
    expect(setIsScanning).toHaveBeenLastCalledWith(true);

    scan.status = 'cancelled';
    await vi.advanceTimersByTimeAsync(3000);
    expect(setIsScanning).toHaveBeenLastCalledWith(false);
  });

  test.each(POLLERS)('%s drops an answer that arrives after the target changed', async (_name, poll) => {
    const answers = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise((resolve) => { answers.push(resolve); }));
    const setters = [vi.fn(), vi.fn(), vi.fn(), vi.fn()];
    poll('s-1', ...setters, TARGET);
    await vi.advanceTimersByTimeAsync(3000);
    const sent = answers.length;
    expect(sent).toBeGreaterThan(0);
    setters.forEach((s) => s.mockClear());

    leaveTarget();
    const row = { scan_id: 's-1', status: 'running' };
    answers.forEach((resolve) => resolve({ ok: true, json: async () => row }));
    await vi.advanceTimersByTimeAsync(30000);
    setters.forEach((s) => expect(s).not.toHaveBeenCalled());
    expect(answers).toHaveLength(sent);
  });

  test('a list refresh of the same target keeps the answers that are on their way', async () => {
    mockScan('running');
    const answer = targetFetch('/api/x');
    cancelAllScanPolls();
    await expect(answer.then((r) => r.json())).resolves.toMatchObject({ scan_id: 's-1' });
  });

  test('a new WAF probe run replaces the row of the last probe before it has a result', async () => {
    const endpoints = [{ scan_id: 'new-1', status: 'running' }, { scan_id: 'new-2', status: 'pending' }];
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, json: async () => ({ in_progress: true, endpoints }) });
    const setRow = vi.fn();
    monitorProbeRun('r-1', vi.fn(), null, setRow, vi.fn());
    await vi.advanceTimersByTimeAsync(10);
    expect(setRow).toHaveBeenCalledWith(expect.objectContaining({ scan_id: 'new-1' }));
  });

  test('IP/Port clears the last row when the target has no scan', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, json: async () => [] });
    const setRow = vi.fn();
    const setStatus = vi.fn();
    await fetchIPPortScans(TARGET, vi.fn(), setRow, setStatus);
    expect(setRow).toHaveBeenLastCalledWith(null);
    expect(setStatus).toHaveBeenLastCalledWith(null);
  });
});
