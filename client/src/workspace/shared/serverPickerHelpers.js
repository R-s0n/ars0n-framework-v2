// Pure helpers for the server picker. The clues, their points and their texts come from the API. This file
// only decides what is shown, in what order, and which tag stands out.
import { matchesQuery } from '../../utils/formatters';

export const VIEW_KEY = 'ars0n.serverPicker.view';

export const SORTS = [
  { value: 'clues', label: 'Most clues' },
  { value: 'ip', label: 'IP address' },
  { value: 'name', label: 'Name' },
  { value: 'status', label: 'Status' },
];

// Chips about a clue. A chip that would show nothing is left out.
export const CLUE_CHIPS = [
  { id: 'login', label: 'Sign-in page' },
  { id: 'hidden', label: 'Hidden server' },
  { id: 'mismatch', label: 'Mismatched certificate' },
];

export function readView() {
  try {
    return window.localStorage.getItem(VIEW_KEY) === 'pictures' ? 'pictures' : 'list';
  } catch {
    return 'list';
  }
}

export function saveView(view) {
  try {
    window.localStorage.setItem(VIEW_KEY, view);
  } catch {
    // Storage is off. The switch still works, it just is not remembered.
  }
}

export const cluesOf = (row) => (Array.isArray(row?.server?.clues) ? row.server.clues : []);

export const hasClue = (row, id) => cluesOf(row).some((c) => c.id === id);

function parseUrl(raw) {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

// The port, unless it is the one everybody expects. Two servers on one address differ only in this.
export function portOf(row) {
  const url = parseUrl(row?.server?.url || row?.name);
  if (!url) return '';
  return url.port || (url.protocol === 'http:' ? '80' : '');
}

export function ipOf(row) {
  if (row?.server?.ip) return row.server.ip;
  const host = (parseUrl(row?.server?.url || row?.name)?.hostname || '').replace(/^\[|\]$/g, '');
  return /^\d+(\.\d+){3}$/.test(host) || host.includes(':') ? host : '';
}

// The IP address in two pieces, so that the last one, the part that differs, can stand out.
export function splitIp(ip) {
  const text = String(ip || '');
  const at = Math.max(text.lastIndexOf('.'), text.lastIndexOf(':'));
  return at < 0 ? ['', text] : [text.slice(0, at + 1), text.slice(at + 1)];
}

export function titleOf(row) {
  return row?.server?.name || ipOf(row) || row?.name || '';
}

// For places that show the title alone: one name can answer on two ports.
export function titleWithPort(row) {
  const port = row?.server?.name || ipOf(row) ? portOf(row) : '';
  return port ? `${titleOf(row)}:${port}` : titleOf(row);
}

function ipParts(ip) {
  const text = String(ip || '').toLowerCase();
  if (!text) return null;
  if (!text.includes(':')) {
    const parts = text.split('.').map(Number);
    return parts.some(Number.isNaN) ? null : [4, ...parts];
  }
  const [head, tail] = text.split('::');
  const groups = (side) => (side ? side.split(':').map((g) => parseInt(g, 16)) : []);
  const left = groups(head);
  const right = tail === undefined ? [] : groups(tail);
  const zeros = new Array(Math.max(0, 8 - left.length - right.length)).fill(0);
  return [6, ...left, ...zeros, ...right];
}

// By number: .27 comes before .123. A server without an address comes last.
export function compareIp(a, b) {
  const x = ipParts(a);
  const y = ipParts(b);
  if (!x || !y) return (x ? 0 : 1) - (y ? 0 : 1);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

const byIp = (a, b) => compareIp(ipOf(a), ipOf(b)) || Number(portOf(a) || 443) - Number(portOf(b) || 443);
const byTitle = (a, b) => titleOf(a).localeCompare(titleOf(b), undefined, { numeric: true, sensitivity: 'base' });
// A server nobody looked at yet has no points at all, which is not the same as zero.
const pointsOf = (row) => (row?.server ? Number(row.server.points) || 0 : -1);
const statusOf = (row) => Number(row?.server?.status) || Number.MAX_SAFE_INTEGER;

const COMPARE = {
  clues: (a, b) => pointsOf(b) - pointsOf(a) || byIp(a, b),
  ip: byIp,
  name: (a, b) => byTitle(a, b) || byIp(a, b),
  status: (a, b) => statusOf(a) - statusOf(b) || byIp(a, b),
};

export function sortServers(rows, sort) {
  return [...rows].sort(COMPARE[sort] || COMPARE.clues);
}

export function searchText(row) {
  const s = row?.server || {};
  return [
    row?.name, s.url, s.name, s.ip, s.title, s.status, s.by_name?.title, s.ask_for, s.sign_in_host,
    ...(s.names || []).map((n) => n.name),
    ...cluesOf(row).map((c) => c.label),
    row?.next_lesson?.title, row?.linked_to,
  ].filter(Boolean).join(' ');
}

export const matchesServer = (row, query) => matchesQuery(searchText(row), query);

// How many servers have a clue with each label.
export function countLabels(rows) {
  const counts = new Map();
  for (const row of rows) {
    for (const label of new Set(cluesOf(row).map((c) => c.label))) {
      counts.set(label, (counts.get(label) || 0) + 1);
    }
  }
  return counts;
}

// Red says "look at this one first". On most of the rows it would say nothing.
export function standsOut(clue, labelCounts, total) {
  return Boolean(clue?.rare) && (labelCounts.get(clue.label) || 0) * 2 <= total;
}

export function topTags(row, labelCounts, total, max = 3) {
  const tags = cluesOf(row).map((c) => ({ ...c, strong: standsOut(c, labelCounts, total) }));
  return [...tags.filter((t) => t.strong), ...tags.filter((t) => !t.strong)].slice(0, max);
}

// The API names its own path. The browser reaches the API under /api.
export function pictureSrc(server) {
  const path = server?.image || '';
  if (!path) return '';
  return path.startsWith('/api/api/') || !path.startsWith('/') ? path : `/api${path}`;
}

function leads(entry) {
  const to = (entry.leads_to || []).filter(Boolean);
  if (entry.leads_here) return to.length > 1 ? 'Leads here, and to other servers too.' : 'Leads exactly here.';
  return to.length > 0 ? `Leads to ${to.join(', ')}.` : 'Leads nowhere.';
}

// Every address of one server: where it comes from, and where it leads.
export function addressesOf(row) {
  const s = row?.server;
  if (!s) return [];
  const origin = {
    certificate: 'On its certificate.',
    page: 'Its page sends you there.',
    reverse_dns: 'Its own name in DNS.',
    address: 'The name it was found by.',
  };
  const names = (s.names || []).map((n) => ({
    value: n.name,
    note: `${origin[n.source] || ''} ${leads(n)}`.trim(),
    own: s.own_name && n.name === s.name,
  }));
  const own = names.filter((n) => n.own);
  const rest = names.filter((n) => !n.own);
  const foundByIp = Boolean(s.ip) && (parseUrl(s.url)?.hostname || '').replace(/^\[|\]$/g, '') === s.ip;
  const ip = s.ip ? [{ value: s.ip, note: foundByIp ? 'The address it was found by.' : 'Its IP address.' }] : [];
  return [...own, ...ip, ...rest];
}
