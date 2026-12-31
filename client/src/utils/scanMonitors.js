import { isLiveStatus } from './formatters';
import { pollScan } from './scanPolling';

export const isLiveScan = (scan) => isLiveStatus(scan?.status, { pendingMeans: 'running' });

export const newestScan = (scans) =>
  scans.reduce(
    (latest, scan) => (latest && !(new Date(scan.created_at) > new Date(latest.created_at)) ? latest : scan),
    null
  );

/** The rows of a run in a list that says which run it is. While the run is on, they aren't all there: no run id. */
export const rowsOfRun = (scan, rows) =>
  Object.assign(Array.isArray(rows) ? rows : [], { runId: scan && !isLiveScan(scan) ? scan.scan_id : null });

/**
 * Follows the newest scan of one tool on one target until it is over.
 *
 * With `statusUrl` a running scan is read from its own status route and the list is read again at the end;
 * without it the list itself is polled. `scanId` starts with a run that was just started.
 * `detailUrl` reads the full row of the newest scan where the list does not carry it.
 * `onNewest(get, scan)` loads what else the card shows. It gets null when the target has no scan.
 */
export const watchScans = (
  { target, slug, scanId = null, statusUrl = null, delay = 5000, rowsOf = (rows) => rows, detailUrl = null, onNewest = null },
  { setScans, setScan, setIsScanning, setStatus }
) => {
  let following = scanId;

  const show = (scan) => {
    setScan(scan);
    setStatus(scan ? scan.status : null);
    setIsScanning(isLiveScan(scan));
  };

  return pollScan(setIsScanning, target?.id, async (get) => {
    if (following) {
      const id = following;
      const scan = await get(statusUrl(id));
      show(scan);
      setScans?.((prev) => {
        const list = Array.isArray(prev) ? prev : [];
        return list.some((s) => s.scan_id === id)
          // The status route of some tools carries fewer fields than the list.
          ? list.map((s) => (s.scan_id === id ? { ...s, ...scan } : s))
          : [scan, ...list];
      });
      if (isLiveScan(scan)) return delay;
      following = null;
      if (!target?.id) return null;
    }

    // The api answers null, not [], for a target without scans.
    const rows = rowsOf(await get(`/api/scopetarget/${target.id}/scans/${slug}`));
    const scans = Array.isArray(rows) ? rows : [];
    let newest = newestScan(scans);
    if (newest && detailUrl) newest = await get(detailUrl(newest.scan_id));
    setScans?.(scans);
    show(newest);
    if (onNewest) await onNewest(get, newest);
    if (!isLiveScan(newest)) return null;
    if (statusUrl) following = newest.scan_id;
    return delay;
  }, { onRefused: () => setIsScanning(false) });
};

// The two shapes App.js uses for nearly every tool.

/** monitor(target, setScans, setScan, setIsScanning, setStatus) */
export const listMonitor = (slug, options = {}) =>
  async (target, setScans, setScan, setIsScanning, setStatus) => {
    if (!target?.id) return;
    await watchScans({ ...options, target, slug }, { setScans, setScan, setIsScanning, setStatus });
  };

/** follow(scanId, setIsScanning, setScans, setScan, setStatus, target): a run that was just started. */
export const runMonitor = (slug, options = {}) =>
  (scanId, setIsScanning, setScans, setScan, setStatus, target = null) => {
    watchScans({ ...options, target, slug, scanId }, { setScans, setScan, setIsScanning, setStatus });
  };
