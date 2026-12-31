import { countLines } from '../../scan/adapters';
import { resultRun } from '../../scan/resultRun';
import { isLiveStatus, normalizeScanStatus } from '../../utils/formatters';
import { visibleThreats } from '../shared/threatHelpers';

export { countLines };

const resultText = (scan) => {
  const raw = scan?.result;
  if (raw && typeof raw === 'object' && 'String' in raw) return raw.Valid === false ? '' : raw.String;
  return raw;
};

// These counts parse the whole result and are asked for on every render, so each row is read once.
function oncePerRow(count) {
  const known = new WeakMap();
  return (scan) => {
    if (!scan || typeof scan !== 'object') return null;
    if (!known.has(scan)) known.set(scan, count(scan));
    return known.get(scan);
  };
}

const isFinished = (run) => ['completed', 'partial'].includes(normalizeScanStatus(run?.status).key);
const isLive = (run) => isLiveStatus(run?.status, { pendingMeans: 'running' });

/**
 * The run whose results count. A run that is on, or that ended without results, doesn't take the place of
 * the last finished one. Null when no run has finished or found anything.
 */
export function countedRun(latest, runs, count) {
  if (!latest) return null;
  if (isFinished(latest)) return latest;
  if (!isLive(latest) && count(latest) > 0) return latest;
  // Asked as if it was running: resultRun() takes the result of a stopped run for one even when it is empty.
  const shown = resultRun({ ...latest, status: 'running' }, runs);
  if (!shown.newerRun) return null;
  return runs.find((run) => run?.scan_id === shown.scan_id && run.created_at === shown.created_at) || shown;
}

/** The run its results window opens, so that the window has what was counted. It says when there is a newer one. */
export function countedRunToOpen(latest, runs, count) {
  const run = countedRun(latest, runs, count);
  if (!run || run.scan_id === latest.scan_id) return latest;
  return { ...run, newerRun: { status: latest.status, created_at: latest.created_at } };
}

/**
 * The count of the run above. What the very first run has found so far counts as well, but its 0 doesn't:
 * it only means that the run isn't over.
 */
export function lastRunCount(latest, runs, count) {
  const run = countedRun(latest, runs, count);
  if (run) return count(run) ?? 0;
  return (latest && count(latest)) || null;
}

/**
 * Network ranges of one tool. `ranges` are those of the run that counts, null until they are loaded.
 */
export const rangeCount = (latest, runs, ranges) =>
  (ranges === null ? null : lastRunCount(latest, runs, () => ranges?.length ?? 0));

/**
 * Web servers one httpx run found. The list of runs only carries the number, the newest run the lines.
 */
export const httpxServerCount = oncePerRow(
  (scan) => countLines(resultText(scan)) ?? (typeof scan.result_count === 'number' ? scan.result_count : null)
);

export const webServersFound = (scan) =>
  (typeof scan?.live_web_servers_found === 'number' ? scan.live_web_servers_found : null);

const nucleiFindings = oncePerRow((scan) => {
  try {
    const raw = resultText(scan);
    const findings = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return Array.isArray(findings) ? findings : [];
  } catch {
    return [];
  }
});

export const nucleiFindingCount = (scan) => nucleiFindings(scan)?.length ?? null;

export const nucleiImpactfulCount = (scan) =>
  nucleiFindings(scan)?.filter((finding) => {
    const severity = finding?.info?.severity?.toLowerCase();
    return severity && severity !== 'info' && severity !== 'informational';
  }).length ?? null;

/**
 * Count unique subdomain hostnames in a Wildcard GAU scan's NDJSON result.
 */
export const gauSubdomainCount = oncePerRow((scan) => {
  if (!scan.result) return null;
  const raw = typeof scan.result === 'object' && 'String' in scan.result
    ? (scan.result.Valid ? scan.result.String : '')
    : scan.result;
  if (!raw || typeof raw !== 'string') return null;
  try {
    const lines = raw.split('\n').filter((line) => line.trim());
    const hosts = new Set();
    for (const line of lines) {
      const parsed = JSON.parse(line);
      if (parsed?.url) {
        try {
          hosts.add(new URL(parsed.url).hostname);
        } catch {
          // ignore malformed URL
        }
      }
    }
    return hosts.size;
  } catch {
    return countLines(raw);
  }
});

/**
 * Sum numbers, returning null if all inputs are null/undefined.
 */
export function sumOrNull(values = []) {
  let hasAny = false;
  let total = 0;
  for (const v of values) {
    if (typeof v === 'number' && Number.isFinite(v)) {
      hasAny = true;
      total += v;
    }
  }
  return hasAny ? total : null;
}

/**
 * Count domains from a Company API scan row (`result` JSON array or newline list).
 */
export function domainsFromScan(scan) {
  if (!scan) return null;
  const raw = scan.result && typeof scan.result === 'object' && 'String' in scan.result
    ? (scan.result.Valid ? scan.result.String : '')
    : scan.result;
  if (!raw) return scan.status === 'success' || scan.status === 'completed' ? 0 : null;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return 0;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) return parsed.length;
      if (parsed && Array.isArray(parsed.domains)) return parsed.domains.length;
      if (parsed && Array.isArray(parsed.results)) return parsed.results.length;
      if (parsed && Array.isArray(parsed.subdomains)) return parsed.subdomains.length;
    } catch {
      return countLines(trimmed);
    }
  }
  return countLines(raw);
}

/**
 * Count Cloud Enum assets from the latest Cloud Enum scan row.
 */
export const cloudEnumAssetCount = oncePerRow((scan) => {
  const raw = resultText(scan);
  if (!raw) return scan.status === 'success' || scan.status === 'completed' ? 0 : null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter((a) => a && a.platform && a.target).length;
      }
    } catch {
      // fall through to line count
    }
  }
  return countLines(raw);
});

const cloudName = (name) =>
  String(name || '').trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/\/+$/, '');

const cloudEnumNames = oncePerRow((scan) => {
  const raw = resultText(scan);
  if (!raw) return [];
  try {
    const assets = JSON.parse(raw);
    return Array.isArray(assets)
      ? assets.filter((a) => a && a.platform && a.target).map((a) => cloudName(a.target))
      : [];
  } catch {
    return String(raw).split(/\r?\n/).map(cloudName);
  }
});

// The `domain` of a Katana row is the root domain it started from. The asset itself is in `url`.
const cloudListNames = oncePerRow((rows) =>
  rows.map((row) => cloudName(typeof row === 'string' ? row : row?.url || row?.domain)));

/**
 * Cloud assets of a company by name, once each, over every tool that finds them. Null while a list isn't
 * loaded yet, and when none of the tools has run.
 */
export function cloudAssetTotal(ws = {}) {
  const amass = ws.amassEnumCompanyCloudDomains;
  const katana = ws.katanaCompanyCloudAssets;
  const cloudEnumRun = countedRun(ws.mostRecentCloudEnumScan, ws.cloudEnumScans, cloudEnumAssetCount)
    || ws.mostRecentCloudEnumScan;
  const listRan = (list, latest, runs) => Boolean(list?.length || countedRun(latest, runs, () => 0));
  const amassRan = listRan(amass, ws.mostRecentAmassEnumCompanyScan, ws.amassEnumCompanyScans);
  const katanaRan = listRan(katana, ws.mostRecentKatanaCompanyScan, ws.katanaCompanyScans);
  if ((amassRan && amass === null) || (katanaRan && katana === null)) return null;

  const names = new Set([
    ...(cloudListNames(amass) || []),
    ...(cloudListNames(katana) || []),
    ...(cloudEnumNames(cloudEnumRun) || []),
  ]);
  names.delete('');
  if (names.size > 0) return names.size;
  return amassRan || katanaRan || isFinished(cloudEnumRun) ? 0 : null;
}

/** The progress of the open target. Null until it is loaded: till then the workspace has the last target's. */
export function progressOf(ws) {
  const progress = ws?.targetProgress;
  return progress && progress.target_id === ws.activeTarget?.id ? progress : null;
}

/**
 * True when one of these steps is done on the open target, also inside a nested workflow. It tells a list
 * that is empty from one that nothing has filled yet.
 */
export function stepDone(ws, ...stepKeys) {
  const doneIn = (lessons) => (lessons || []).some((lesson) =>
    (lesson.steps || []).some((step) => step.state === 'done' && stepKeys.includes(step.key))
      || (lesson.nested?.over === 'lessons' && doneIn(lesson.nested.lessons)));
  return doneIn(progressOf(ws)?.lessons);
}

/**
 * A count that is read from the server. Its 0 is a result once one of the steps that fill the list is done.
 */
export function listCount(count, ws, ...stepKeys) {
  if (typeof count !== 'number') return null;
  return count > 0 || stepDone(ws, ...stepKeys) ? count : null;
}

/**
 * What has to change before the answer about whose root domains these are is asked for again.
 */
export function wildcardCandidatesKey(ws = {}) {
  return [
    ws.consolidatedCompanyDomainsCount || 0,
    ws.mostRecentInvestigateScan?.scan_id || '',
    ws.mostRecentInvestigateScan?.status || '',
    ws.mostRecentCTLCompanyScan?.scan_id || '',
    ws.mostRecentCTLCompanyScan?.status || '',
    ws.assetRefreshKey || 0,
  ].join('|');
}

/**
 * Sum the 5 Company attack surface asset counts (excluding live web servers to avoid double-counting).
 * Returns null when all five are 0.
 */
export function attackSurfaceTotal(ws = {}) {
  const sum =
    Number(ws.attackSurfaceASNsCount || 0) +
    Number(ws.attackSurfaceNetworkRangesCount || 0) +
    Number(ws.attackSurfaceIPAddressesCount || 0) +
    Number(ws.attackSurfaceFQDNsCount || 0) +
    Number(ws.attackSurfaceCloudAssetsCount || 0);
  return sum > 0 ? sum : null;
}

/** Whether the findings of this attack tool run count, see countedRun(). */
export const isCountedVectorRun = (run) => Boolean(run) && (isFinished(run) || (!isLive(run) && run.finding_count > 0));

/**
 * The attack tool run whose findings count. The status answer only knows the newest run, App.js adds the last
 * finished one as `counted_scan`.
 */
export function countedVectorScan(status) {
  if (status?.counted_scan) return status.counted_scan;
  const scan = status?.scan;
  if (typeof scan?.finding_count !== 'number') return null;
  return scan.finding_count > 0 || !scan.status || isFinished(scan) ? scan : null;
}

/**
 * Sum findings for an Attack tools section from `vectorToolStatus`.
 */
export function attackSectionFindings(ws = {}, tools = []) {
  return sumOrNull(tools.map((tool) => countedVectorScan(ws.vectorToolStatus?.[tool.key])?.finding_count));
}

/** How many attack tools the findings come from. */
export const attackToolsCounted = (ws = {}) =>
  Object.values(ws.vectorToolStatus || {}).filter((status) => countedVectorScan(status)).length;

/**
 * Build the generated "N of M shown have a flow mapped" summary count for Threat model results.
 */
export function threatFlowMappedSummary(ws = {}) {
  if (ws.threatFlowLinksError) return null;
  const shown = Object.values(ws.threatModelResults || {}).flatMap((list) =>
    visibleThreats(list, ws.threatStatusFilter, ws.threatSeverityFilter, ws.threatAuthFilter)
  );
  if (shown.length === 0) return null;
  const byThreat = ws.threatFlowLinksByThreat || {};
  const mapped = shown.filter((t) => (byThreat[String(t.id)] || []).length > 0).length;
  return `${mapped} of ${shown.length} shown have a flow mapped`;
}
