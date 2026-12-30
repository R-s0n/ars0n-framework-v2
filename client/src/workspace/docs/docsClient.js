/**
 * Client cache, preference sync, and local search ranking for embedded /api/docs.
 */

let indexCache = null;
let indexInFlight = null;
const pageCache = new Map();

export function resetDocsCache() {
  indexCache = null;
  indexInFlight = null;
  pageCache.clear();
}

export function loadDocsIndex() {
  if (indexCache) return Promise.resolve(indexCache);
  if (!indexInFlight) {
    indexInFlight = fetch('/api/docs')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        indexCache = data;
        return data;
      })
      .catch((err) => {
        indexInFlight = null;
        throw err;
      });
  }
  return indexInFlight;
}

export function loadDocsPage(docPath) {
  const key = String(docPath || '').replace(/^\/+/, '').replace(/\.md$/i, '');
  if (!key) return Promise.reject(new Error('Missing docs path'));
  if (pageCache.has(key)) return Promise.resolve(pageCache.get(key));
  return fetch(`/api/docs/file?path=${encodeURIComponent(key)}&full=true`)
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.json();
    })
    .then((data) => {
      pageCache.set(key, data);
      return data;
    });
}

export function searchDocsServer(query, max = 25) {
  const q = String(query || '').trim();
  if (!q) return Promise.resolve({ hits: [], total_matches: 0 });
  return fetch(`/api/docs/search?q=${encodeURIComponent(q)}&max=${max}`)
    .then((res) => (res.ok ? res.json() : { hits: [], total_matches: 0 }))
    .catch(() => ({ hits: [], total_matches: 0 }));
}

export function searchKnowledgeServer(query, max = 10) {
  const q = String(query || '').trim();
  if (!q) return Promise.resolve({ hits: [], total_matches: 0 });
  return fetch(`/api/knowledge-base/search?q=${encodeURIComponent(q)}&max=${max}`)
    .then((res) => (res.ok ? res.json() : { hits: [], total_matches: 0 }))
    .catch(() => ({ hits: [], total_matches: 0 }));
}

// Synced tab preferences (OS + API language) across every open page and panel.
const TAB_LISTENERS = new Set();
const DEFAULT_TABS = { os: 'Windows', lang: 'cURL' };

export function readDocsTabs() {
  const out = { ...DEFAULT_TABS };
  try {
    const os = window.localStorage.getItem('ars0n.docs.tab.os');
    const lang = window.localStorage.getItem('ars0n.docs.tab.lang');
    if (os) out.os = os;
    if (lang) out.lang = lang;
  } catch {
    // ignore
  }
  return out;
}

export function writeDocsTab(group, label) {
  if (!group || !label) return;
  try {
    window.localStorage.setItem(`ars0n.docs.tab.${group}`, label);
  } catch {
    // ignore
  }
  const current = readDocsTabs();
  for (const fn of TAB_LISTENERS) {
    try {
      fn(current);
    } catch {
      // ignore
    }
  }
}

export function subscribeDocsTabs(listener) {
  TAB_LISTENERS.add(listener);
  return () => TAB_LISTENERS.delete(listener);
}

// Remember when the operator opened a results modal (for Docs Home "Get started" row).
export function markResultsModalOpened() {
  try {
    window.localStorage.setItem('ars0n.docs.resultsOpened', '1');
  } catch {
    // ignore
  }
}

export function hasOpenedResultsModal() {
  try {
    return window.localStorage.getItem('ars0n.docs.resultsOpened') === '1';
  } catch {
    return false;
  }
}

// Map internal tool keys (toolNames.js / workflowCards.js / scanKinds.go) to server/docs/tools/<slug>.
const TOOL_KEY_TO_DOC_SLUG = {
  'amass-intel': 'amass-intel',
  metabigor: 'metabigor',
  'metabigor-company': 'metabigor',
  'ip-port': 'ip-and-port-scan',
  'ip-port-scan': 'ip-and-port-scan',
  'company-metadata': 'screenshots',
  'google-dorking': 'google-dorking',
  'reverse-whois': 'reverse-whois',
  securitytrails: 'securitytrails',
  'securitytrails-company': 'securitytrails',
  'github-recon': 'github-recon-tools',
  shodan: 'shodan-cli-api',
  'shodan-company': 'shodan-cli-api',
  censys: 'censys',
  'censys-company': 'censys',
  'cloud-enum': 'cloud-enum',
  'amass-enum': 'amass-enum',
  'amass-enum-company': 'amass-enum',
  amass: 'amass-enum',
  dnsx: 'dnsx',
  'dnsx-company': 'dnsx',
  subfinder: 'subfinder',
  assetfinder: 'assetfinder',
  ctl: 'ctl',
  'ctl-company': 'ctl',
  sublist3r: 'passive-osint',
  'passive-osint': 'passive-osint',
  shuffledns: 'shuffledns',
  shufflednscustom: 'shuffledns',
  cewl: 'cewl',
  subdomainizer: 'subdomainizer',
  katana: 'katana',
  'katana-company': 'katana',
  'katana-url': 'katana',
  gospider: 'gospider',
  'gospider-url': 'gospider',
  gau: 'gau',
  'gau-url': 'gau',
  waybackurls: 'waybackurls',
  linkfinder: 'linkfinder',
  'linkfinder-url': 'linkfinder',
  httpx: 'httpx',
  nuclei: 'nuclei',
  'nuclei-company': 'nuclei',
  'nuclei-wildcard': 'nuclei',
  screenshots: 'screenshots',
  'nuclei-screenshot': 'screenshots',
  metadata: 'screenshots',
  'waf-probe': 'routing-and-waf-probe',
  'endpoint-scan': 'endpoint-investigation',
  'endpoint-investigation': 'endpoint-investigation',
  'reflection-probe': 'reflection-probe',
  arjun: 'arjun',
  x8: 'x8',
  ffuf: 'ffuf',
  'ffuf-url': 'ffuf',
  dalfox: 'dalfox',
  domdig: 'domdig',
  xssfuzz: 'xssfuzz',
  sqlmap: 'sqlmap',
  ghauri: 'ghauri',
  sqlidetector: 'sqlidetector',
  commix: 'commix',
  sstimap: 'sstimap',
  tinja: 'tinja',
  lfimap: 'lfimap',
  lfihunt: 'lfihunt',
  recollapse: 'recollapse',
  'nuclei-dast': 'nuclei-dast',
  ssrfmap: 'ssrfmap',
  wcvs: 'wcvs',
  cacheboom: 'cacheboom',
  smugglex: 'smugglex',
  http2smugl: 'http2smugl',
  nomore403: 'nomore403',
  forbidden: 'forbidden',
  'graphql-cop': 'graphql-cop',
  clairvoyance: 'clairvoyance',
  graphw00f: 'graphw00f',
  snallygaster: 'snallygaster',
  mantra: 'mantra',
  trufflehog: 'trufflehog',
  'git-dumper': 'git-dumper',
  gittools: 'gittools',
  'upload-bypass': 'upload-bypass',
  'jwt-tool': 'jwt-tool',
  pphack: 'pphack',
  // Workflow-native workspace cards that link directly to their step/guide docs
  'auto-scan': 'guides/scan-a-wildcard-automatically',
  consolidate: 'workflows/wildcard/consolidate-round-1',
  authentication: 'workflows/url/authentication',
  authorization: 'workflows/url/authorization',
  'endpoint-consolidation': 'workflows/url/endpoints',
  'flow-detection': 'workflows/url/request-flows',
  'flow-builder': 'workflows/url/request-flows',
  investigate: 'workflows/company/consolidate-root-domains',
  'investigate-fqdns': 'workflows/company/attack-surface',
  'manual-crawl': 'guides/record-a-manual-crawl',
  'replay-requests': 'guides/replay-and-change-a-request',
  stride: 'workflows/url/threat-modeling',
  triage: 'workflows/url/attack-vectors',
};

export function docPathForTool(toolKey) {
  if (!toolKey) return null;
  const k = String(toolKey).trim().toLowerCase();
  const mapped = TOOL_KEY_TO_DOC_SLUG[k] || k.replace(/_/g, '-');
  return mapped.includes('/') ? mapped : `tools/${mapped}`;
}

export function docPathForWorkflowStep(workflowKey, sectionId) {
  if (!workflowKey || !sectionId || sectionId === 'overview') {
    return 'workflows/how-workflows-work';
  }
  return `workflows/${workflowKey}/${sectionId}`;
}

export function docPathForAppView(view, workflowKey, sectionId) {
  if (view === 'global-scans') return 'guides/scan-many-targets-at-once';
  if (view === 'workflows') return 'workflows/build-your-own-workflow';
  if (view === 'tools') return 'guides/send-urls-or-an-api-file-to-burp';
  if (view === 'targets') return 'guides/add-a-scope-target';
  if (view === 'knowledge-base') return 'start/a-tour-of-the-app';
  if (view === 'workspace') return docPathForWorkflowStep(workflowKey, sectionId);
  return 'start/a-tour-of-the-app';
}

export const SETTINGS_TAB_DOC_PATHS = {
  'rate-limits': 'reference/rate-limits',
  'custom-http': 'reference/custom-http',
  'api-keys': 'reference/api-keys',
  integrations: 'reference/integrations',
  'oob-webhook': 'reference/oob-and-webhooks',
  'mcp-server': 'reference/mcp-server',
  data: 'reference/data',
};

export const DOC_TYPE_LABELS = {
  concept: 'Concept',
  tutorial: 'Tutorial',
  'how-to': 'How-to',
  step: 'Workflow step',
  tool: 'Tool',
  reference: 'Reference',
  api: 'API reference',
  troubleshooting: 'Troubleshooting',
  lesson: 'Lesson',
};

// High-value setting shortcuts for instant client-side search (grouped under Settings).
const SETTING_SHORTCUTS = [
  { title: 'Rate limits', detail: 'Settings, Rate limits', path: 'reference/rate-limits', keywords: 'rate limit slider speed rps ctl amass httpx subfinder gau shuffledns' },
  { title: 'Custom HTTP headers and User-Agent', detail: 'Settings, Custom HTTP', path: 'reference/custom-http', keywords: 'user agent custom header proxy program header' },
  { title: 'API keys', detail: 'Settings, API keys', path: 'reference/api-keys', keywords: 'securitytrails shodan censys github openai anthropic gemini api key provider' },
  { title: 'Integrations (Burp Suite and HackerOne)', detail: 'Settings, Integrations', path: 'reference/integrations', keywords: 'burp proxy api hackerone scope integration' },
  { title: 'OOB and webhooks', detail: 'Settings, OOB and webhooks', path: 'reference/oob-and-webhooks', keywords: 'oob webhook callback collector blind ssrf' },
  { title: 'MCP server settings', detail: 'Settings, MCP server', path: 'reference/mcp-server', keywords: 'mcp token ai assistant claude goal gate' },
  { title: 'Data export and import', detail: 'Settings, Data', path: 'reference/data', keywords: 'export import rs0n backup database' },
  { title: 'Environment variables', detail: 'Reference, Environment variables', path: 'reference/environment-variables', keywords: 'ARS0N_MASTER_KEY MCP_REQUIRE_AUTH DATABASE_URL ARS0N_PUBLIC_MODE' },
  { title: 'Katana settings (depth, rate limit, concurrency)', detail: 'Tools, Katana', path: 'tools/katana', keywords: 'katana depth rate limit concurrency timeout field scope jsluice' },
  { title: 'Session keeper interval', detail: 'Guides, Keep a session alive', path: 'guides/keep-a-session-alive', keywords: 'session keeper renew token login interval' },
];

export function rankLocalDocsSearch(index, rawQuery) {
  const q = String(rawQuery || '').trim().toLowerCase();
  if (!q || !index) return { pages: [], tools: [], settings: [], errors: [] };
  const words = q.split(/\s+/).filter(Boolean);
  const matchesAll = (hay) => words.every((w) => hay.includes(w));

  const scorePage = (p) => {
    const title = String(p.title || '').toLowerCase();
    const summary = String(p.summary || '').toLowerCase();
    const headings = (p.headings || []).map((h) => String(h.text || '').toLowerCase());
    const keywords = (p.keywords || []).join(' ').toLowerCase();
    const full = `${title} ${summary} ${headings.join(' ')} ${keywords} ${p.path}`;
    if (!matchesAll(full)) return -1;

    if (title === q) return 100;
    if (title.startsWith(q)) return 85;
    if (title.includes(q)) return 70;
    if (headings.some((h) => h === q || h.startsWith(q))) return 55;
    if (headings.some((h) => h.includes(q))) return 45;
    if (summary.includes(q)) return 35;
    if (words.every((w) => title.includes(w))) return 60;
    return 20;
  };

  const allPages = Array.isArray(index.pages) ? index.pages : [];
  const scored = [];
  for (const p of allPages) {
    const score = scorePage(p);
    if (score >= 0) {
      scored.push({ page: p, score: p.lesson ? score - 12 : score });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.page.title.localeCompare(b.page.title));

  const pages = scored
    .filter((x) => x.page.type !== 'tool')
    .slice(0, 6)
    .map((x) => ({
      title: x.page.title,
      detail: x.page.summary,
      where: x.page.section || 'Docs',
      path: x.page.path,
    }));

  const tools = scored
    .filter((x) => x.page.type === 'tool')
    .slice(0, 4)
    .map((x) => ({
      title: x.page.title,
      detail: x.page.summary,
      where: 'Tool',
      path: x.page.path,
    }));

  const settings = SETTING_SHORTCUTS.filter((s) =>
    matchesAll(`${s.title} ${s.detail} ${s.keywords}`.toLowerCase())
  )
    .slice(0, 4)
    .map((s) => ({
      title: s.title,
      detail: s.detail,
      where: 'Setting',
      path: s.path,
    }));

  const allErrors = Array.isArray(index.errors) ? index.errors : [];
  const errors = allErrors
    .filter((e) => {
      const hay = `${e.match} ${e.what_you_see} ${e.area} ${e.why} ${e.fix} ${(e.tools || []).join(' ')}`.toLowerCase();
      return matchesAll(hay) || q.includes(String(e.match || '').toLowerCase().replace(/[".]/g, '').trim());
    })
    .slice(0, 4)
    .map((e) => ({
      id: e.id,
      title: e.match,
      detail: e.what_you_see,
      where: 'Fix a problem',
      path: 'fix/find-your-error-message',
      errorId: e.id,
    }));

  return { pages, tools, settings, errors };
}
