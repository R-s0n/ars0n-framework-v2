import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { cancelAllScanPolls, fetchForTarget, getPendingScanPollCount, leaveTarget, pollScan, targetFetch } from './scanPolling';
import monitorKatanaURL, { monitorActiveScan as katanaURL } from './monitorKatanaURLScanStatus';
import { monitorActiveScan as gauURL } from './monitorGAUURLScanStatus';
import { monitorActiveScan as waybackURLs } from './monitorWaybackURLsScanStatus';
import { monitorActiveScan as linkFinderURL } from './monitorLinkFinderURLScanStatus';
import { monitorActiveScan as ffufURL } from './monitorFFUFURLScanStatus';
import { monitorActiveScan as goSpiderURL } from './monitorGoSpiderURLScanStatus';
import { monitorActiveScan as katanaCompany } from './monitorKatanaCompanyScanStatus';
import amassEnumCompany, { monitorAmassEnumCompanyScans } from './monitorAmassEnumCompanyScanStatus';
import monitorIPPort, { monitorActiveScan as ipPort } from './monitorIPPortScanStatus';
import monitorNuclei, { monitorNucleiScans } from './monitorNucleiScanStatus';
import monitorDNSxCompany, { monitorDNSxCompanyScans } from './monitorDNSxCompanyScanStatus';
import monitorWAFProbe, { monitorProbeRun, monitorActiveScan as wafProbe } from './monitorWAFProbeScanStatus';
import monitorMetaData, { monitorCompanyMetaDataScanStatus } from './monitorMetaDataScanStatus';
import monitorArjun, { monitorActiveScan as arjun } from './monitorArjunScanStatus';
import monitorX8, { monitorActiveScan as x8 } from './monitorX8ScanStatus';
import monitorAmass from './monitorScanStatus';
import monitorHttpx from './monitorHttpxScanStatus';
import monitorAmassIntel from './monitorAmassIntelScanStatus';
import monitorMetabigor from './monitorMetabigorCompanyScanStatus';
import monitorAssetfinder from './monitorAssetfinderScanStatus';
import monitorCTL from './monitorCTLScanStatus';
import monitorCTLCompany from './monitorCTLCompanyScanStatus';
import monitorCeWL from './monitorCeWLScanStatus';
import monitorCensys from './monitorCensysCompanyScanStatus';
import monitorCloudEnum from './monitorCloudEnumScanStatus';
import monitorFFUF from './monitorFFUFURLScanStatus';
import monitorGau from './monitorGauScanStatus';
import monitorGAUURL from './monitorGAUURLScanStatus';
import monitorGitHub from './monitorGitHubReconScanStatus';
import monitorGoSpider from './monitorGoSpiderScanStatus';
import monitorGoSpiderURL from './monitorGoSpiderURLScanStatus';
import monitorInvestigate from './monitorInvestigateScanStatus';
import monitorKatanaCompany from './monitorKatanaCompanyScanStatus';
import monitorLinkFinder from './monitorLinkFinderURLScanStatus';
import monitorScreenshots from './monitorNucleiScreenshotScanStatus';
import monitorSecurityTrails from './monitorSecurityTrailsCompanyScanStatus';
import monitorShodan from './monitorShodanCompanyScanStatus';
import monitorShuffleDNS from './monitorShuffleDNSScanStatus';
import monitorSubdomainizer from './monitorSubdomainizerScanStatus';
import monitorSubfinder from './monitorSubfinderScanStatus';
import monitorSublist3r from './monitorSublist3rScanStatus';
import monitorWayback from './monitorWaybackURLsScanStatus';

const TARGET = { id: 't-1', type: 'URL' };

// Answers every status request with the row's current status, and every list request with that row.
function mockScan(status) {
  const scan = { scan_id: 's-1', status, created_at: '2026-12-26T10:00:00Z' };
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => ({
    ok: true,
    json: async () => {
      if (/\/scans\/(httpx|ip-port)$/.test(url)) return { scans: [{ ...scan }] };
      if (/\/(scans\/[a-z0-9-]+|metadata-scans)$/.test(url)) return [{ ...scan }];
      if (/\/(networks|dns|subdomain|cloud|dns-records|cloud-domains|cloud-assets)$/.test(url)) return null;
      return { ...scan };
    },
  }));
  return scan;
}

beforeEach(() => {
  vi.useFakeTimers();
  leaveTarget(TARGET.id);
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
  ['Arjun', arjun],
  ['x8', x8],
  ['WAF probe', wafProbe],
  ['IP/Port', ipPort],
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
  [
    'DNSx Company',
    (id, setIs, setScans, setScan, setStatus, target) =>
      monitorDNSxCompany(id, setIs, setScans, setScan, setStatus, null, target),
  ],
  [
    'Nuclei',
    (id, setIs, setScans, setScan, setStatus, target) =>
      monitorNuclei(id, setIs, setScans, setStatus, setScan, target.id, vi.fn()),
  ],
];

// Every card that is loaded when a target opens: (target, setScans, setScan, setIsScanning, setStatus).
const extra = () => vi.fn();
const CARDS = [
  ['Amass', (...a) => monitorAmass(...a, extra(), extra(), extra())],
  ['Amass Intel', (...a) => monitorAmassIntel(...a, extra())],
  ['Metabigor', (...a) => monitorMetabigor(...a, extra())],
  ['Amass Enum Company', monitorAmassEnumCompanyScans],
  ['DNSx Company', monitorDNSxCompanyScans],
  ['Katana Company', monitorKatanaCompany],
  ['Nuclei', monitorNucleiScans],
  ['Company metadata', (target, ...a) => monitorCompanyMetaDataScanStatus(target, 'ip-1', ...a)],
  ['Metadata', monitorMetaData],
  ['IP/Port', monitorIPPort],
  ['httpx', monitorHttpx],
  ['Assetfinder', monitorAssetfinder],
  ['CTL', monitorCTL],
  ['CTL Company', monitorCTLCompany],
  ['CeWL', monitorCeWL],
  ['Censys', monitorCensys],
  ['Cloud Enum', monitorCloudEnum],
  ['Gau', monitorGau],
  ['GitHub Recon', monitorGitHub],
  ['GoSpider', monitorGoSpider],
  ['Investigate', monitorInvestigate],
  ['Screenshots', monitorScreenshots],
  ['SecurityTrails', monitorSecurityTrails],
  ['Shodan', monitorShodan],
  ['ShuffleDNS', monitorShuffleDNS],
  ['Subdomainizer', monitorSubdomainizer],
  ['Subfinder', monitorSubfinder],
  ['Sublist3r', monitorSublist3r],
  ['Katana URL', monitorKatanaURL],
  ['LinkFinder URL', monitorLinkFinder],
  ['Waybackurls', monitorWayback],
  ['GAU URL', monitorGAUURL],
  ['GoSpider URL', monitorGoSpiderURL],
  ['ffuf URL', monitorFFUF],
  ['WAF probe', monitorWAFProbe],
  ['Arjun', monitorArjun],
  ['x8', monitorX8],
];
const cardSetters = () => ({ setScans: vi.fn(), setScan: vi.fn(), setIsScanning: vi.fn(), setStatus: vi.fn() });
const load = (monitor, s, target = TARGET) => monitor(target, s.setScans, s.setScan, s.setIsScanning, s.setStatus);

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

  describe.each(CARDS)('%s card', (_name, monitor) => {
    test('keeps what it shows through a network error and a 502, and goes on when the server is back', async () => {
      const scan = mockScan('running');
      const s = cardSetters();
      await load(monitor, s);
      expect(s.setIsScanning).toHaveBeenLastCalledWith(true);
      Object.values(s).forEach((setter) => setter.mockClear());

      const answer = fetch.getMockImplementation();
      let down = 0;
      fetch.mockImplementation(async () => {
        down += 1;
        if (down % 2) throw new TypeError('Failed to fetch');
        return { ok: false, status: 502, text: async () => '<html>Bad gateway</html>' };
      });
      await vi.advanceTimersByTimeAsync(20000);
      expect(down).toBeGreaterThan(1);
      Object.values(s).forEach((setter) => expect(setter).not.toHaveBeenCalled());

      scan.status = 'success';
      fetch.mockImplementation(answer);
      await vi.advanceTimersByTimeAsync(40000);
      expect(s.setIsScanning).toHaveBeenLastCalledWith(false);
      expect(s.setStatus).toHaveBeenLastCalledWith('success');
      expect(getPendingScanPollCount()).toBe(0);
    });

    test('clears the last row when the server says there is no scan', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, json: async () => null });
      const s = cardSetters();
      await load(monitor, s);
      expect(s.setScans).toHaveBeenLastCalledWith([]);
      expect(s.setScan).toHaveBeenLastCalledWith(null);
      expect(s.setStatus).toHaveBeenLastCalledWith(null);
      expect(s.setIsScanning).toHaveBeenLastCalledWith(false);
    });

    test('asks nothing for a target that is not the open one', async () => {
      mockScan('running');
      const s = cardSetters();
      await load(monitor, s, { id: 't-2', type: 'URL' });
      await vi.advanceTimersByTimeAsync(30000);
      expect(fetch).not.toHaveBeenCalled();
      Object.values(s).forEach((setter) => expect(setter).not.toHaveBeenCalled());
    });
  });

  test.each(['pending', 'running', 'discovering_ips', 'port_scanning'])('IP/Port keeps polling on %s', async (liveStatus) => {
    const scan = mockScan(liveStatus);
    const s = cardSetters();
    await load(monitorIPPort, s);
    await vi.advanceTimersByTimeAsync(9500);
    expect(s.setIsScanning).not.toHaveBeenCalledWith(false);

    scan.status = 'cancelled';
    await vi.advanceTimersByTimeAsync(10000);
    expect(s.setIsScanning).toHaveBeenLastCalledWith(false);
    const calls = fetch.mock.calls.length;
    await vi.advanceTimersByTimeAsync(60000);
    expect(fetch).toHaveBeenCalledTimes(calls);
  });

  test('a poll waits longer after each failure and starts over after an answer', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'));
    const onRetry = vi.fn();
    pollScan('card', TARGET.id, async (get) => { await get('/api/x'); return 1000; }, { onRetry });
    const asked = [];
    for (let second = 0; second <= 120; second += 1) {
      const before = fetch.mock.calls.length;
      await vi.advanceTimersByTimeAsync(second ? 1000 : 0);
      if (fetch.mock.calls.length > before || (second === 0 && before)) asked.push(second);
    }
    expect(asked).toEqual([0, 2, 6, 14, 30, 60, 90, 120]);
    expect(onRetry).toHaveBeenCalledTimes(8);

    fetch.mockResolvedValue({ ok: true, json: async () => ({}) });
    await vi.advanceTimersByTimeAsync(30000);
    fetch.mockClear();
    fetch.mockRejectedValue(new TypeError('Failed to fetch'));
    await vi.advanceTimersByTimeAsync(3100);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  test('a poll ends when the server refuses, with the reason the server gave', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: false, status: 404, text: async () => '{"message":"Scan not found"}' });
    const onRefused = vi.fn();
    await pollScan('card', TARGET.id, (get) => get('/api/x'), { onRefused });
    expect(onRefused).toHaveBeenCalledWith(expect.objectContaining({ status: 404, message: 'Scan not found' }));
    expect(getPendingScanPollCount()).toBe(0);
  });

  test('a second poll of a card replaces the first, also while its answer is on the way', async () => {
    const answers = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise((resolve) => { answers.push(resolve); }));
    const s = cardSetters();
    const first = load(monitorSubfinder, s);
    const second = load(monitorSubfinder, s);
    answers[1]({ ok: true, json: async () => [{ scan_id: 'new', status: 'running', created_at: '2026-12-26T11:00:00Z' }] });
    await second;
    answers[0]({ ok: true, json: async () => [] });
    // The caller of the replaced poll is not left waiting.
    await first;
    expect(s.setScan).toHaveBeenLastCalledWith(expect.objectContaining({ scan_id: 'new' }));
    expect(getPendingScanPollCount()).toBe(1);
  });

  test('a request made for a target that is no longer open is never sent', async () => {
    mockScan('success');
    const done = vi.fn();
    fetchForTarget('t-2', '/api/x').then(done, done);
    await vi.advanceTimersByTimeAsync(10);
    expect(fetch).not.toHaveBeenCalled();
    expect(done).not.toHaveBeenCalled();
    await expect(fetchForTarget(TARGET.id, '/api/x').then((r) => r.ok)).resolves.toBe(true);
  });

  test('the Amass card gets its cloud domains as one list', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => ({
      ok: true,
      json: async () => {
        if (url.endsWith('/scans/amass')) return [{ scan_id: 's-1', status: 'success', created_at: '2026-12-26T10:00:00Z' }];
        if (url.endsWith('/cloud')) return { aws_domains: ['a.example.com'], azure_domains: null, gcp_domains: ['g.example.com'] };
        return null;
      },
    }));
    const setCloudDomains = vi.fn();
    await monitorAmass(TARGET, vi.fn(), vi.fn(), vi.fn(), vi.fn(), vi.fn(), vi.fn(), setCloudDomains);
    expect(setCloudDomains).toHaveBeenLastCalledWith([
      { type: 'AWS', name: 'a.example.com' },
      { type: 'GCP', name: 'g.example.com' },
    ]);
  });

  test('Nuclei publishes the live row while the scan runs', async () => {
    mockScan('running');
    const setScan = vi.fn();
    const setIsScanning = vi.fn();
    monitorNuclei('s-1', setIsScanning, vi.fn(), vi.fn(), setScan, 't-1', vi.fn());
    await vi.advanceTimersByTimeAsync(10);
    expect(setScan).toHaveBeenCalledWith(expect.objectContaining({ scan_id: 's-1', status: 'running' }));
    expect(setIsScanning).not.toHaveBeenCalledWith(false);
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
});
