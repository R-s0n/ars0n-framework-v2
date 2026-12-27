import { countLines } from '../../scan/adapters';
import { visibleThreats } from '../shared/threatHelpers';

export { countLines };

// These counts parse the whole result and are asked for on every render, so each row is read once.
function oncePerRow(count) {
  const known = new WeakMap();
  return (scan) => {
    if (!scan || typeof scan !== 'object') return null;
    if (!known.has(scan)) known.set(scan, count(scan));
    return known.get(scan);
  };
}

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
  const raw = scan.result && typeof scan.result === 'object' && 'String' in scan.result
    ? (scan.result.Valid ? scan.result.String : '')
    : scan.result;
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

/**
 * Sum findings for an Attack tools section from `vectorToolStatus`.
 */
export function attackSectionFindings(ws = {}, tools = []) {
  const statusMap = ws.vectorToolStatus || {};
  const counts = [];
  for (const tool of tools) {
    const scan = statusMap[tool.key]?.scan;
    if (scan && typeof scan.finding_count === 'number') {
      counts.push(scan.finding_count);
    }
  }
  return sumOrNull(counts);
}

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
