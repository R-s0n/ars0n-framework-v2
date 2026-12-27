import { runMonitor, watchScans } from './scanMonitors';
import { pollScan } from './scanPolling';

// The probe has four terminal states, not two. `partial` and `aborted` both carry a real result
// (the probe checkpoints after every phase and flushes on SIGTERM), so treating them as failures
// would throw away findings the operator already paid for in requests.
const TERMINAL = ['success', 'partial', 'aborted', 'error'];
const RUNNING = ['pending', 'running'];

export const isTerminalProbeStatus = (status) => TERMINAL.includes(status);
export const isRunningProbeStatus = (status) => RUNNING.includes(status);

const options = { statusUrl: (scanId) => `/api/waf-probe/status/${scanId}`, delay: 1000 };

const monitorWAFProbeScanStatus = async (
  activeTarget,
  setWAFProbeScans,
  setMostRecentWAFProbeScan,
  setIsWAFProbeScanning,
  setMostRecentWAFProbeScanStatus
) => {
  if (!activeTarget) return;

  await watchScans(
    {
      ...options,
      target: activeTarget,
      slug: 'waf-probe',
      onNewest: (_get, scan) => {
        // Takes over from this poll: the run goes on when its newest scan is over.
        if (scan?.run_id && isRunningProbeStatus(scan.status)) {
          monitorProbeRun(
            scan.run_id,
            setIsWAFProbeScanning,
            setWAFProbeScans,
            setMostRecentWAFProbeScan,
            setMostRecentWAFProbeScanStatus,
            activeTarget
          );
        }
      },
    },
    {
      setScans: setWAFProbeScans,
      setScan: setMostRecentWAFProbeScan,
      setIsScanning: setIsWAFProbeScanning,
      setStatus: setMostRecentWAFProbeScanStatus,
    }
  );
};

export const monitorActiveScan = runMonitor('waf-probe', options);

// A multi-endpoint run is N scans worked through one at a time, so no single scan's status answers
// "is the run finished". Polling the run instead does, and it lets the card show the most recent
// finished endpoint while the remaining ones are still being probed, rather than pinning the card to
// a scan that stays `pending` for most of the run and displays nothing.
export const monitorProbeRun = (
  runId,
  setIsWAFProbeScanning,
  setWAFProbeScans,
  setMostRecentWAFProbeScan,
  setMostRecentWAFProbeScanStatus,
  activeTarget = null
) => {
  pollScan(setIsWAFProbeScanning, activeTarget?.id, async (get) => {
    const run = await get(`/api/waf-probe/run/${runId}/results`);
    const endpoints = Array.isArray(run.endpoints) ? run.endpoints : [];

    // The last endpoint that actually produced something. Endpoints run in order, so this walks
    // forward as the run progresses and the card always shows the newest real result.
    const finished = endpoints.filter((e) => isTerminalProbeStatus(e.status) && e.result);
    const latest = finished[finished.length - 1]
      // Without any result yet, the row of this run still has to replace the row of an older probe.
      || endpoints.find((e) => isRunningProbeStatus(e.status))
      || endpoints[endpoints.length - 1];
    if (latest) {
      setMostRecentWAFProbeScan(latest);
      setMostRecentWAFProbeScanStatus(latest.status);
    }

    if (activeTarget && setWAFProbeScans) {
      const scans = await get(`/api/scopetarget/${activeTarget.id}/scans/waf-probe`);
      if (Array.isArray(scans)) setWAFProbeScans(scans);
    }

    setIsWAFProbeScanning(Boolean(run.in_progress));
    return run.in_progress ? 3000 : null;
  }, { onRefused: () => setIsWAFProbeScanning(false) });
};

export default monitorWAFProbeScanStatus;
