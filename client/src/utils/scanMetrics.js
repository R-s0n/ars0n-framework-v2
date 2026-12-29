// Pure scan-metric helpers shared by workflow cards, overview, and scan bridge.
import { formatEstimate } from './formatters';

// Count non-empty lines in an httpx scan's result blob.
export const getHttpxResultsCount = (scan) => {
  if (!scan?.result?.String) return 0;
  return scan.result.String.split('\n').filter((line) => line.trim()).length;
};

// Estimate IP/Port scan duration in seconds: about 1000 addresses a minute, 20 ports each.
export const calculateEstimatedScanSeconds = (networkRanges) => {
  if (!Array.isArray(networkRanges) || networkRanges.length === 0) return null;
  const totalIPs = networkRanges.reduce((total, range) => {
    const cidr = range?.cidr_block || range?.cidr;
    if (!cidr || !String(cidr).includes('/')) return total;
    const [, prefix] = String(cidr).split('/');
    const prefixLength = parseInt(prefix, 10);
    if (!Number.isFinite(prefixLength) || prefixLength < 0 || prefixLength > 32) return total;
    return total + Math.pow(2, 32 - prefixLength);
  }, 0);
  if (totalIPs <= 0) return null;
  return Math.ceil(totalIPs / 1000) * 60;
};

// Formatted IP/Port estimate using the shared formatEstimate rule (BUILD-SPEC 2.14).
export const calculateEstimatedScanTime = (networkRanges) => {
  return formatEstimate(calculateEstimatedScanSeconds(networkRanges));
};

// Count Nuclei findings per canonical severity bucket for SeveritySummary (BUILD-SPEC 2.10, 2.16).
export const countNucleiSeverities = (result) => {
  if (!result) return null;
  let findings = [];
  try {
    findings = typeof result === 'string' ? JSON.parse(result) : result;
  } catch {
    return null;
  }
  if (!Array.isArray(findings) || findings.length === 0) return null;

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const raw = String(f?.info?.severity || f?.severity || 'info').trim().toLowerCase();
    if (raw === 'critical') counts.critical += 1;
    else if (raw === 'high') counts.high += 1;
    else if (raw === 'medium' || raw === 'med' || raw === 'moderate') counts.medium += 1;
    else if (raw === 'low') counts.low += 1;
    else counts.info += 1;
  }
  return counts;
};

// What one run found, for history and finish messages. The cards show toolEndpointCounts instead, the
// total over all runs: the latest run may be a one-host probe.
//
// Every URL-discovery tool writes the same summary sentence, so the count is parsed in one place
// rather than five copies of the same regex.
export function countURLToolEndpoints(scan) {
  if (!scan || !scan.result) return null;
  // TWO summary shapes are in play and this has to read both. The live-target crawlers write
  // "Found N direct endpoints and M adjacent endpoints with parameters". The archive tools query
  // several hosts per run and write "Found N direct and M adjacent endpoints across H of T hosts"
  // so the host count has somewhere to live. Matching only the first shape reported 0 on both
  // archive cards while their scans were finding hundreds of endpoints, which reads as a broken
  // tool rather than a parser that stopped matching.
  const match = String(scan.result).match(/Found (\d+) direct(?: endpoints)? and (\d+) adjacent endpoints/);
  return match ? parseInt(match[1], 10) + parseInt(match[2], 10) : null;
}
