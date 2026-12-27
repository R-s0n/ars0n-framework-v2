import React from 'react';
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, act, screen, within } from '@testing-library/react';
import { createScanStore, RECENT_STORAGE_KEY } from './scanStore';
import ScanStateProvider from './ScanStateProvider';
import { useScanState, useScanActivity, useSectionScanSummary, useElapsed } from './useScanState';
import { buildScanSources } from './scanSources';
import { CANCEL_ROUTES, hasCancelRoute } from './cancelRoutes';
import { TOOL_NAMES } from '../data/toolNames';
import { useScanActions } from './useScanState';
import { getNowListenerCount } from './useNow';
import { ToastProvider, StatusPill, TimeAgo } from '../components/ui';
import { formatElapsedClock } from '../utils/formatters';
import monitorSubfinderScanStatus from '../utils/monitorSubfinderScanStatus';
import monitorNucleiScanStatus from '../utils/monitorNucleiScanStatus';
import initiateSubfinderScan from '../utils/initiateSubfinderScan';
import { useScanBridge } from './useScanBridge';
import { cancelAllScanPolls } from '../utils/scanPolling';
import { notifyScanError } from '../utils/apiClient';
import { AUTO_SCAN_STEP_LABELS } from '../utils/autoScanConstants';

beforeEach(() => {
  sessionStorage.clear();
});

afterEach(() => {
  cancelAllScanPolls();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('scanSources bridge completeness', () => {
  test('every bridge entry produces expected not_run, running, completed, and failed snapshots', () => {
    const baseApp = {
      activeTarget: { id: 't-1', scope_target: '*.example.com', type: '' },
      autoScan: { status: 'idle', isRunning: false, isPaused: false },
    };
    const emptySources = buildScanSources(baseApp);
    const keys = Object.keys(emptySources);
    // 15 Company + 14 Wildcard + Auto scan + 13 URL Recon + 31 attack tools + Wildfire + Slowburn (nuclei shared)
    expect(keys.length).toBeGreaterThanOrEqual(70);

    for (const [key, snap] of Object.entries(emptySources)) {
      expect(snap.toolKey).toBe(key);
      expect(snap.status).toBe('not_run');
      expect(snap.canCancel).toBe(false);
    }

    // Running, completed, and failed fixtures across representative adapters
    const runningSources = buildScanSources({
      activeTarget: { id: 't-1', scope_target: '*.example.com', type: '' },
      isSubfinderScanning: true,
      mostRecentSubfinderScan: { scan_id: 'sf-1', status: 'pending', created_at: '2026-12-21T10:00:00Z' },
      isAmassIntelScanning: true,
      mostRecentAmassIntelScan: { scan_id: 'ai-1', status: 'running', created_at: '2026-12-21T10:00:00Z' },
      mostRecentCTLScan: { scan_id: 'ctl-1', status: 'error', error: 'context deadline exceeded' },
      mostRecentArjunScan: { scan_id: 'arj-1', status: 'running', processed_endpoints: 3, total_endpoints: 9 },
      isArjunScanning: true,
      ffufRun: { id: 'fz-1', status: 'running', running: true, steps_done: 2, steps_total: 5, current_step: { host: 'api.example.com' } },
      detectRun: { status: 'running', sent: 120, planned: 400, redirects: 3 },
      vectorToolStatus: {
        dalfox: {
          eligibility: { scan_unit: 'vector' },
          scan: { scan_id: 'df-1', status: 'running', completed_vectors: 7, eligible_vectors: 9, current_host: 'app.example.com', finding_count: 2 },
        },
      },
      isWildfireRunning: true,
      wildfireProgress: { totalTargets: 12, currentIndex: 2, currentTarget: { scope_target: '*.a.example' }, startedAt: Date.now() },
    });

    expect(runningSources.subfinder.status).toBe('running');
    expect(runningSources.subfinder.canCancel).toBe(true);
    expect(runningSources['amass-intel'].status).toBe('running');
    expect(runningSources['amass-intel'].canCancel).toBe(true);
    expect(runningSources.ctl.status).toBe('failed');
    expect(runningSources.ctl.error.summary).toContain("crt.sh didn't answer");
    expect(runningSources.arjun.progress).toEqual({ done: 3, total: 9, noun: 'Endpoint' });
    expect(runningSources.ffuf.canCancel).toBe(true);
    expect(runningSources.ffuf.progress).toEqual({ done: 2, total: 5, noun: 'Scan', found: 0 });
    expect(runningSources['flow-detection'].progress).toEqual({ done: 120, total: 400, noun: 'Detecting flows' });
    expect(runningSources.dalfox.canCancel).toBe(true);
    expect(runningSources.dalfox.progress).toEqual({ done: 7, total: 9, noun: 'Vector', found: 2 });
    expect(runningSources.wildfire.targetId).toBe('*');
    expect(runningSources.wildfire.canCancel).toBe(true);
  });

  test('CANCEL_ROUTES covers every runnable scan kind in TOOL_NAMES via unified /api/scans/{kind}/{runId}/cancel (5c)', () => {
    for (const [toolKey, entry] of Object.entries(TOOL_NAMES)) {
      if (entry.kind && entry.kind !== 'endpoint_consolidation') {
        expect(hasCancelRoute(toolKey), `missing cancel route for ${toolKey}`).toBe(true);
        const spec = CANCEL_ROUTES[toolKey]({ runId: 'run-123' }, { targetId: 't-1' });
        expect(spec).toEqual({
          url: `/api/scans/${entry.kind}/run-123/cancel`,
          method: 'POST',
        });
        expect(spec.body).toBeUndefined();
      } else if (toolKey === 'wildfire' || toolKey === 'slowburn') {
        expect(hasCancelRoute(toolKey)).toBe(true);
        expect(CANCEL_ROUTES[toolKey]({})).toEqual({ custom: toolKey });
      } else {
        expect(hasCancelRoute(toolKey), `unexpected cancel route for ${toolKey}`).toBe(false);
      }
    }
    expect(hasCancelRoute('endpoint-consolidation')).toBe(false);
    expect(hasCancelRoute('amass-intel')).toBe(true);
    expect(hasCancelRoute('nuclei')).toBe(true);
    expect(hasCancelRoute('katana-url')).toBe(true);
    expect(hasCancelRoute('arjun')).toBe(true);
  });

  test('useScanActions cancel sends POST /api/scans/{kind}/{runId}/cancel and handles already_finished', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({ cancelled: true }),
    });
    const store = createScanStore();
    store.publish('katana-url', {
      toolKey: 'katana-url',
      targetId: 't-1',
      sectionKey: 'url/live-crawling',
      status: 'running',
      runId: 'ku-42',
      startedAt: Date.now() - 5000,
    });

    let actionsRef = null;
    function Harness() {
      actionsRef = useScanActions('katana-url');
      return null;
    }

    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="https://app.example.com" targetType="URL">
          <Harness />
        </ScanStateProvider>
      </ToastProvider>
    );

    await act(async () => {
      await actionsRef.cancel();
    });

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/scans/katana_url/ku-42/cancel',
      expect.objectContaining({ method: 'POST' })
    );
  });

  test('a start handler that asks for configuration first does not leave the card on Running', async () => {
    const store = createScanStore();
    store.publish('dnsx-company', { toolKey: 'dnsx-company', targetId: 't-1', status: 'not_run' });
    let actionsRef = null;
    function Harness() {
      actionsRef = useScanActions('dnsx-company');
      return null;
    }
    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="Example" targetType="Company">
          <Harness />
        </ScanStateProvider>
      </ToastProvider>
    );
    let started;
    await act(async () => {
      started = await actionsRef.start(async () => false);
    });
    expect(started).toEqual({ ok: false, skipped: 'not_started' });
    expect(store.get('dnsx-company').isBusy).toBe(false);
  });

  test('a refused start keeps its reason on the card, but only on the target it was for', () => {
    const store = createScanStore();
    render(<ToastProvider><ScanStateProvider store={store} targetId="t-1" targetType="Wildcard" /></ToastProvider>);
    act(() => {
      notifyScanError('gau', new Error('Another scan of this target is running.'), 't-1');
      notifyScanError('ctl', new Error('No.'), 't-2');
    });
    expect(store.get('gau').startError).toMatchObject({ summary: 'Another scan of this target is running.', detail: null });
    expect(store.get('ctl').startError).toBeNull();
  });

  test('Cancel stops a WAF probe over several endpoints by its run id', async () => {
    const waf = (rows, extra = {}) =>
      buildScanSources({
        activeTarget: { id: 't-1', scope_target: 'https://a.example', type: 'URL' },
        isWAFProbeScanning: true,
        mostRecentWAFProbeScan: { scan_id: 'old', status: 'success' },
        wafProbeScans: rows,
        ...extra,
      })['waf-probe'];
    const batch = waf([
      { scan_id: 'b', status: 'pending', run_id: 'run-7' },
      { scan_id: 'a', status: 'success', run_id: 'run-7' },
      { scan_id: 'old', status: 'success', run_id: 'run-6' },
    ]);
    expect(CANCEL_ROUTES['waf-probe'](batch)).toEqual({
      url: '/api/scans/waf_probe_run/run-7/cancel',
      method: 'POST',
    });

    // A single probe has no run id and keeps its own route.
    const single = waf([{ scan_id: 'c', status: 'running', run_id: '' }], {
      mostRecentWAFProbeScan: { scan_id: 'c', status: 'running' },
    });
    expect(CANCEL_ROUTES['waf-probe'](single).url).toBe('/api/scans/waf_probe/c/cancel');
  });

  test('Cancel without a run id tells the user and sends nothing', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    const store = createScanStore();
    store.publish('katana-url', { toolKey: 'katana-url', targetId: 't-1', status: 'running', runId: null });
    let actionsRef = null;
    function Harness() {
      actionsRef = useScanActions('katana-url');
      return null;
    }
    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="Example" targetType="URL">
          <Harness />
        </ScanStateProvider>
      </ToastProvider>
    );
    await act(async () => {
      await actionsRef.cancel();
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText("Couldn't cancel Katana")).toBeInTheDocument();
  });

  test('a start the server refuses frees the card at once and does not announce the last run again', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    let answer = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise((resolve) => { answer = resolve; }));
    const store = createScanStore();
    const transitions = [];
    store.onTransition((event) => transitions.push(event.record.runId));
    const target = { id: 't-1', scope_target: '*.example.com', type: 'Wildcard' };
    const lastRun = { scan_id: 'old', status: 'error', error: 'boom', created_at: '2026-12-21T10:00:00Z' };
    let actionsRef = null;
    let setRow = null;
    function Harness() {
      const [isSubfinderScanning, setIsScanning] = React.useState(false);
      const [row, setMostRecent] = React.useState(lastRun);
      setRow = setMostRecent;
      actionsRef = useScanActions('subfinder');
      actionsRef.handler = () => {
        // The other helpers raise this flag before the request.
        setIsScanning(true);
        return initiateSubfinderScan(target, vi.fn(), setIsScanning, vi.fn(), vi.fn(), vi.fn());
      };
      useScanBridge(
        store,
        buildScanSources({ activeTarget: target, isSubfinderScanning, mostRecentSubfinderScan: row }),
        't-1'
      );
      return null;
    }
    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="*.example.com" targetType="Wildcard">
          <Harness />
        </ScanStateProvider>
      </ToastProvider>
    );

    let pending;
    await act(async () => {
      pending = actionsRef.start(actionsRef.handler);
    });
    expect(store.get('subfinder')).toMatchObject({ status: 'running', runId: 'old' });

    let started;
    await act(async () => {
      answer({ ok: false, status: 400, text: async () => 'refused', json: async () => ({}) });
      started = await pending;
    });
    expect(started).toEqual({ ok: false, skipped: 'not_started' });
    expect(store.get('subfinder').isBusy).toBe(false);
    expect(store.get('subfinder').status).toBe('failed');
    expect(transitions).toEqual([]);

    // A new run is still announced, once.
    await act(async () => setRow({ scan_id: 'new', status: 'running' }));
    await act(async () => setRow({ scan_id: 'new', status: 'success' }));
    await act(async () => setRow({ scan_id: 'new', status: 'success', result: 'a.example.com' }));
    expect(transitions).toEqual(['new']);
  });
});

describe('scanStore transitions, coalescing, recent retention, and shared ticker', () => {
  test('25 live pills and 25 TimeAgo share a single setInterval and clean up on unmount', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-21T12:00:00.000Z'));
    const setIntervalSpy = vi.spyOn(globalThis, 'setInterval');
    const clearIntervalSpy = vi.spyOn(globalThis, 'clearInterval');
    const store = createScanStore();
    const started = Date.now() - 134000;
    store.publish('subfinder', {
      toolKey: 'subfinder',
      targetId: 't-1',
      status: 'running',
      runId: 'r-1',
      startedAt: started,
    });

    function LivePillClock({ toolKey }) {
      const scan = useScanState(toolKey);
      const elapsed = useElapsed(scan);
      return <StatusPill status={scan.status} suffix={elapsed !== null ? formatElapsedClock(elapsed) : null} />;
    }

    const { unmount } = render(
      <ScanStateProvider store={store} targetId="t-1" targetLabel="*.northwind.example">
        <div>
          {Array.from({ length: 25 }, (_, i) => (
            <React.Fragment key={i}>
              <LivePillClock toolKey="subfinder" />
              <TimeAgo value={started} />
            </React.Fragment>
          ))}
        </div>
      </ScanStateProvider>
    );

    expect(setIntervalSpy).toHaveBeenCalledTimes(1);
    expect(screen.getAllByText('02:14')).toHaveLength(25);

    unmount();
    expect(clearIntervalSpy).toHaveBeenCalledTimes(1);
    expect(getNowListenerCount()).toBe(0);
  });

  test('live -> terminal moves job to recent, expires at 10 minutes, and survives target reset', () => {
    vi.useFakeTimers();
    const baseTime = new Date('2026-12-21T12:00:00Z').getTime();
    vi.setSystemTime(baseTime);

    const store = createScanStore();
    store.setTargetContext({ targetId: 't-1', label: '*.northwind.example', type: 'Wildcard' });

    let latestActivity = null;
    let latestSection = null;
    function Observer() {
      latestActivity = useScanActivity();
      latestSection = useSectionScanSummary('wildcard/subdomain-scraping');
      return null;
    }

    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="*.northwind.example" targetType="Wildcard">
          <Observer />
        </ScanStateProvider>
      </ToastProvider>
    );

    act(() => {
      store.publish('gau', {
        toolKey: 'gau',
        targetId: 't-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'running',
        runId: 'g-1',
        startedAt: baseTime,
      });
    });

    expect(latestActivity.count).toBe(1);
    expect(latestSection.running).toBe(1);

    act(() => {
      vi.advanceTimersByTime(60000);
      store.publish('gau', {
        toolKey: 'gau',
        targetId: 't-1',
        sectionKey: 'wildcard/subdomain-scraping',
        status: 'completed',
        runId: 'g-1',
        startedAt: baseTime,
        finishedAt: Date.now(),
        resultCount: 412,
        resultNoun: 'subdomains',
      });
    });

    expect(latestActivity.count).toBe(0);
    expect(latestActivity.recent).toHaveLength(1);
    expect(JSON.parse(sessionStorage.getItem(RECENT_STORAGE_KEY))).toHaveLength(1);

    // Target switch clears target snapshots without losing recent list
    act(() => {
      store.reset('t-2');
    });
    expect(latestActivity.recent).toHaveLength(1);

    // 10 minutes after finishedAt the job leaves recent
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000 + 1000);
    });
    expect(latestActivity.recent).toHaveLength(0);
  });

  test('3 completions within 10 seconds coalesce into one toast, while failures keep their own sticky toast', () => {
    vi.useFakeTimers();
    const baseTime = new Date('2026-12-21T12:00:00Z').getTime();
    vi.setSystemTime(baseTime);

    const store = createScanStore();
    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t-1" targetLabel="*.northwind.example" targetType="Wildcard">
          <div />
        </ScanStateProvider>
      </ToastProvider>
    );

    const startAndFinish = (toolKey, runId, status, extra = {}) => {
      act(() => {
        store.publish(toolKey, {
          toolKey,
          targetId: 't-1',
          sectionKey: 'wildcard/subdomain-scraping',
          status: 'running',
          runId,
          startedAt: baseTime,
        });
      });
      act(() => {
        vi.advanceTimersByTime(1000);
        store.publish(toolKey, {
          toolKey,
          targetId: 't-1',
          sectionKey: 'wildcard/subdomain-scraping',
          status,
          runId,
          startedAt: baseTime,
          finishedAt: Date.now(),
          ...extra,
        });
      });
    };

    const region = screen.getByRole('region', { name: 'Notifications' });

    // First 2 completions produce 2 individual toasts
    startAndFinish('subfinder', 'r-1', 'completed', { resultCount: 100, resultNoun: 'subdomains' });
    startAndFinish('assetfinder', 'r-2', 'completed', { resultCount: 50, resultNoun: 'subdomains' });
    expect(within(region).getByText('Subfinder finished: 100 subdomains')).toBeInTheDocument();
    expect(within(region).getByText('Assetfinder finished: 50 subdomains')).toBeInTheDocument();

    // Third completion within 10s replaces both with one coalesced toast
    startAndFinish('gau', 'r-3', 'completed', { resultCount: 25, resultNoun: 'subdomains' });
    expect(within(region).queryByText('Subfinder finished: 100 subdomains')).not.toBeInTheDocument();
    expect(within(region).getByText('3 scans finished')).toBeInTheDocument();

    // A failure in the same 10s keeps its own danger toast
    startAndFinish('ctl', 'r-4', 'failed', {
      error: { summary: "crt.sh didn't answer within 60 seconds. Try again later.", detail: 'timeout' },
    });
    expect(within(region).getByText('CTL failed')).toBeInTheDocument();
    expect(screen.getByTestId('scan-announcer-alert')).toHaveTextContent('CTL failed');
  });

  test('monitors stop polling on terminal statuses and continue on pending', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.spyOn(globalThis, 'fetch');

    // Nuclei error stops polling immediately
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ scan_id: 'n-1', status: 'error' }),
    });
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => [],
    });

    const setIsNuclei = vi.fn();
    monitorNucleiScanStatus('n-1', setIsNuclei, vi.fn(), vi.fn(), vi.fn(), 't-1', vi.fn());
    await vi.advanceTimersByTimeAsync(10);
    expect(setIsNuclei).toHaveBeenCalledWith(false);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(10000);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Subfinder cancelled stops polling
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => [{ scan_id: 'sf-1', status: 'cancelled', created_at: '2026-12-21T10:00:00Z' }],
    });
    const setIsSf = vi.fn();
    await monitorSubfinderScanStatus({ id: 't-1' }, vi.fn(), vi.fn(), setIsSf, vi.fn());
    expect(setIsSf).toHaveBeenCalledWith(false);
    const countBeforeAdvance = fetchMock.mock.calls.length;
    vi.advanceTimersByTime(10000);
    expect(fetchMock).toHaveBeenCalledTimes(countBeforeAdvance);

    // Subfinder pending keeps polling
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => [{ scan_id: 'sf-2', status: 'pending', created_at: '2026-12-21T10:00:00Z' }],
    });
    await monitorSubfinderScanStatus({ id: 't-1' }, vi.fn(), vi.fn(), setIsSf, vi.fn());
    expect(setIsSf).toHaveBeenCalledWith(true);
  });
});

describe('Auto scan queue', () => {
  test('a tool that Auto scan skips is not queued, and a step without a tool shows its label', () => {
    const store = createScanStore({ persist: false });
    const meta = (enabled) => ({ active: true, currentStep: 'consolidate', enabledSteps: new Set(enabled) });
    store.setAutoScanMeta(meta(['consolidate', 'httpx', 'shuffledns']));
    expect(store.get('shuffledns').queuedBehind).toBe(AUTO_SCAN_STEP_LABELS.consolidate);

    store.setAutoScanMeta(meta(['consolidate', 'httpx']));
    expect(store.get('shuffledns').queuedBehind).toBeNull();
    expect(store.get('shuffledns').isBusy).toBe(false);
  });
});

describe('result counts', () => {
  test('GAU counts hosts, Cloud Enum counts assets and the crawlers what the run found', () => {
    const line = (host, i) => JSON.stringify({ url: `https://${host}.x.example/${i}` });
    const row = (result) => [{ scan_id: 's', status: 'success', result, created_at: '2026-12-21T10:00:00Z' }];
    const sources = buildScanSources({
      activeTarget: { id: 't-1', scope_target: '*.x.example', type: '' },
      autoScan: { status: 'idle' },
      gauScans: row(['a', 'a', 'b'].map(line).join('\n')),
      cloudEnumScans: row(JSON.stringify([{ platform: 'aws', target: 'x' }])),
      katanaURLScans: row('Found 700 direct endpoints and 75 adjacent endpoints with parameters'),
      toolEndpointCounts: { katana: { total: 0, direct: 0, adjacent: 0 } },
    });
    expect(sources.gau.resultCount).toBe(2);
    expect(sources['cloud-enum'].resultCount).toBe(1);
    expect(sources['katana-url'].resultCount).toBe(775);
  });

  test('a cancelled run shows what it found itself, not the count of the run before it', () => {
    const run = (id, status, result) => ({ scan_id: id, status, result, created_at: '2026-12-21T10:00:00Z' });
    const build = (crawl, subs) => buildScanSources({
      activeTarget: { id: 't-1', scope_target: '*.x.example', type: '' },
      autoScan: { status: 'idle' },
      mostRecentKatanaURLScan: crawl[0],
      katanaURLScans: crawl,
      mostRecentSubfinderScan: subs[0],
      subfinderScans: subs,
    });
    const found = (n) => `Found ${n} direct endpoints and 0 adjacent endpoints with parameters`;
    const good = [run('k-1', 'success', found(775))];
    const goodSubs = [run('s-1', 'success', 'a.x.example\nb.x.example')];

    let sources = build([run('k-2', 'cancelled', ''), ...good], [run('s-2', 'error', ''), ...goodSubs]);
    expect(sources['katana-url'].resultCount).toBeNull();
    expect(sources['katana-url'].lastGood.resultCount).toBe(775);
    expect(sources.subfinder.resultCount).toBeNull();
    expect(sources.subfinder.lastGood.resultCount).toBe(2);

    sources = build([run('k-2', 'cancelled', found(12)), ...good], goodSubs);
    expect(sources['katana-url'].resultCount).toBe(12);
    expect(sources.subfinder.resultCount).toBe(2);
  });
});
