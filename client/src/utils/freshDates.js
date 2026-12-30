/**
 * User-local date formatting and human-readable helpers for fresh scans and asset history.
 * Dates follow BUILD.md section 6: "today", "yesterday", then date ("7 December" / "7 Dec");
 * when two scans fall on the same local calendar day, time is appended.
 */

const MONTHS_LONG = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];
const MONTHS_SHORT = [
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
];

export const ONE_DAY_MS = 24 * 60 * 60 * 1000;

export function toDate(value) {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function localDayKey(value) {
  const d = toDate(value);
  if (!d) return '';
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export function formatLocalTime(value) {
  const d = toDate(value);
  if (!d) return '';
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

export function isAtLeast24HoursAgo(value, now = new Date()) {
  const d = toDate(value);
  if (!d) return false;
  return now.getTime() - d.getTime() >= ONE_DAY_MS;
}

export function calendarDayDiff(value, now = new Date()) {
  const d = toDate(value);
  if (!d) return null;
  const startNow = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startVal = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  return Math.round((startNow - startVal) / ONE_DAY_MS);
}

/**
 * Formats a date in the user's time zone:
 * - "today" / "Today" (with date if longToday is true)
 * - "yesterday" / "Yesterday"
 * - "7 December" (short: "7 Dec")
 * Appends time when includeTime is true (used when two scans fall on the same local day).
 */
export function formatFreshDate(value, opts = {}) {
  const {
    now = new Date(),
    short = false,
    capitalize = false,
    includeTime = false,
    longToday = false,
  } = opts;
  const d = toDate(value);
  if (!d) return '';
  const diff = calendarDayDiff(d, now);
  const months = short ? MONTHS_SHORT : MONTHS_LONG;
  const dayMonth = `${d.getDate()} ${months[d.getMonth()]}`;

  let text;
  if (diff === 0) {
    if (longToday) {
      text = `${capitalize ? 'Today' : 'today'}, ${dayMonth}`;
    } else {
      text = capitalize ? 'Today' : 'today';
    }
  } else if (diff === 1) {
    text = capitalize ? 'Yesterday' : 'yesterday';
  } else {
    text = dayMonth;
  }

  if (includeTime) {
    const t = formatLocalTime(d);
    if (t) text = `${text}, ${t}`;
  }
  return text;
}

export function formatDaysAgo(value, now = new Date()) {
  const diff = calendarDayDiff(value, now);
  if (diff === null) return '';
  if (diff <= 0) return 'today';
  if (diff === 1) return 'yesterday';
  return `${diff} days ago`;
}

/**
 * Returns a Set of local day keys that appear more than once in timestamps, so callers know
 * which scan labels need a clock time added.
 */
export function duplicateDayKeys(timestamps = []) {
  const counts = new Map();
  for (const ts of timestamps) {
    const k = localDayKey(ts);
    if (!k) continue;
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  const dups = new Set();
  for (const [k, n] of counts.entries()) {
    if (n > 1) dups.add(k);
  }
  return dups;
}

export function assetKindNoun(kind, count = 2) {
  const singular = count === 1;
  switch (kind) {
    case 'network_ranges':
      return singular ? 'network range' : 'network ranges';
    case 'root_domains':
      return singular ? 'root domain' : 'root domains';
    case 'web_servers':
      return singular ? 'web server' : 'web servers';
    case 'subdomains':
    default:
      return singular ? 'subdomain' : 'subdomains';
  }
}

export function assetKindHeading(kind) {
  switch (kind) {
    case 'network_ranges':
      return 'Network ranges';
    case 'root_domains':
      return 'Root domains';
    case 'web_servers':
      return 'Web servers';
    case 'subdomains':
    default:
      return 'Subdomains';
  }
}

export function assetKindsForTargetType(targetType) {
  const t = String(targetType || '').toLowerCase();
  if (t === 'company') {
    return [
      { key: 'root_domains', label: 'Root domains' },
      { key: 'web_servers', label: 'Web servers' },
      { key: 'network_ranges', label: 'Network ranges' },
    ];
  }
  if (t === 'wildcard') {
    return [
      { key: 'subdomains', label: 'Subdomains' },
      { key: 'web_servers', label: 'Web servers' },
    ];
  }
  return [];
}

const TOOL_LABELS = {
  amass: 'Amass',
  amass_intel: 'Amass Intel',
  metabigor: 'Metabigor',
  announced_ranges: 'RIPEstat',
  ip_port_scan: 'IP and port scan',
  live_web_servers: 'Live web servers',
  google_dorking: 'Google dorking',
  reverse_whois: 'Reverse Whois',
  ctl_company: 'Certificate transparency',
  securitytrails_company: 'SecurityTrails',
  censys_company: 'Censys',
  github_recon: 'GitHub Recon',
  shodan_company: 'Shodan',
  sublist3r: 'Sublist3r',
  assetfinder: 'Assetfinder',
  ctl: 'Certificate transparency',
  subfinder: 'Subfinder',
  gau: 'GAU',
  shuffledns: 'ShuffleDNS',
  shuffledns_custom: 'ShuffleDNS custom',
  gospider: 'GoSpider',
  subdomainizer: 'Subdomainizer',
  httpx: 'httpx',
};

export function humanAssetToolName(key) {
  const k = String(key || '').trim();
  if (!k) return 'Scan';
  if (k.startsWith('own:')) return k.slice(4);
  return TOOL_LABELS[k] || k;
}

export function formatFoundBySummary(sources = []) {
  const list = Array.isArray(sources) ? sources.filter(Boolean) : [];
  if (list.length === 0) return '';
  if (list.length === 1) return humanAssetToolName(list[0]);
  return `${list.length} tools`;
}

export function formatFoundByList(sources = []) {
  const list = Array.isArray(sources) ? sources.filter(Boolean).map(humanAssetToolName) : [];
  if (list.length <= 1) return list[0] || '';
  if (list.length === 2) return `${list[0]} and ${list[1]}`;
  return `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`;
}

export function formatFreshCountTitle(kind, nNew, nBack) {
  const parts = [];
  if (nNew > 0) parts.push(`${nNew} new ${assetKindNoun(kind, nNew)}`);
  if (nBack > 0) {
    if (parts.length > 0) {
      parts.push(nBack === 1 ? '1 is back' : `${nBack} are back`);
    } else {
      parts.push(nBack === 1 ? `1 ${assetKindNoun(kind, 1)} is back` : `${nBack} ${assetKindNoun(kind, nBack)} are back`);
    }
  }
  return parts.join(', ');
}

export function formatFreshStepBadge(nNew, nBack) {
  const parts = [];
  if (nNew > 0) parts.push(`${nNew} new`);
  if (nBack > 0) parts.push(`${nBack} back`);
  return parts.join(', ');
}

/**
 * Computes the next lesson button target after a fresh round finds new items (BUILD.md section 6),
 * skipping any lesson that is not in the user's current workflow.
 */
export function nextLessonForFreshRound(kind, currentSectionId, merged, workflowSections = []) {
  const byId = new Map((workflowSections || []).map((s) => [s.id, s]));
  const candidates = [];
  switch (kind) {
    case 'root_domains':
      if (!merged) candidates.push('consolidate-root-domains');
      candidates.push('wildcard-workflow');
      break;
    case 'network_ranges':
      candidates.push('live-web-servers');
      break;
    case 'subdomains':
      if (currentSectionId === 'brute-force') {
        candidates.push('consolidate-round-2', 'consolidate-round-1');
      } else if (currentSectionId === 'javascript-discovery') {
        candidates.push('consolidate-round-3', 'consolidate-round-1');
      } else {
        candidates.push('consolidate-round-1');
      }
      break;
    case 'web_servers':
      candidates.push('url-workflow');
      break;
    default:
      break;
  }
  for (const id of candidates) {
    if (id === currentSectionId) continue;
    if (byId.has(id)) return byId.get(id);
  }
  return null;
}
