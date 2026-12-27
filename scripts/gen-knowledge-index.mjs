#!/usr/bin/env node
// Generates docker/mcp-server/src/data/knowledgeIndex.json from server/knowledge-base/*.md.
//
// Zero runtime LLM or API key is required inside ars0n-framework-v2:
//   - Phase 1 deterministically parses all 27 markdown files into:
//       * ~732 rich disclosed reports (10 category files + writeups-collection.md)
//       * ~90 structured rejection / false-positive / downgrade / duplicate / OOS rules
//       * 4,454 deduplicated HackerOne top-report index entries
//   - Phase 2 (--enrich, offline build-time only) uses Gemini 3.5 Flash to tag the ~732
//     rich reports + ~90 rejection rules with canonical attackCatalog.json attack_ids[],
//     CWE IDs, tech_stack[], surfaces[], auth_state, chain_primitives[], and crisp
//     one-line takeaways (resumable cache; never required at runtime).
//
// Usage:
//   node scripts/gen-knowledge-index.mjs              # deterministic + reuse cached enrichments
//   node scripts/gen-knowledge-index.mjs --enrich     # enrich missing items via GEMINI_API_KEY
//   node scripts/gen-knowledge-index.mjs --check      # verify index exists and matches KB hash
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const KB_DIR = path.join(ROOT, 'server', 'knowledge-base');
const ATTACK_CATALOG_PATH = path.join(ROOT, 'docker', 'mcp-server', 'src', 'data', 'attackCatalog.json');
const OUT_PATH = path.join(ROOT, 'docker', 'mcp-server', 'src', 'data', 'knowledgeIndex.json');
const MODEL = process.env.GEMINI_ENRICH_MODEL || 'models/gemini-3.5-flash';
const API_BASE = 'https://generativelanguage.googleapis.com/v1beta';

const attackCatalog = JSON.parse(fs.readFileSync(ATTACK_CATALOG_PATH, 'utf8'));
const VALID_ATTACK_IDS = new Set(attackCatalog.attacks.map((a) => a.id));

const H1_SECTION_TO_ATTACK = {
  'Top XSS Reports': ['xss'],
  'Top SSRF Reports': ['ssrf'],
  'Top SQL Injection Reports': ['sql-injection'],
  'Top RCE Reports': ['os-command-injection'],
  'Top IDOR Reports': ['idor'],
  'Top CSRF Reports': ['csrf'],
  'Top XXE Reports': ['xxe'],
  'Top Open Redirect Reports': ['open-redirect'],
  'Top Race Condition Reports': ['race-condition'],
};

const FILE_DEFAULT_ATTACKS = {
  'reports/accepted/auth-bypass-reports.md': ['authentication-bypass'],
  'reports/accepted/idor-reports.md': ['idor'],
  'reports/accepted/race-condition-reports.md': ['race-condition'],
  'reports/accepted/rce-reports.md': ['os-command-injection'],
  'reports/accepted/sqli-reports.md': ['sql-injection'],
  'reports/accepted/ssrf-reports.md': ['ssrf'],
  'reports/accepted/xss-reports.md': ['xss'],
};

const TECH_PATTERNS = [
  ['graphql', /\bgraphql\b/i],
  ['oauth', /\boauth2?\b|\boidc\b|\bopenid\b/i],
  ['saml', /\bsaml\b/i],
  ['jwt', /\bjwt\b|\bjson web token/i],
  ['websocket', /\bwebsocket\b|\bws:\/\//i],
  ['aws', /\baws\b|\bs3\b|\bimds\b|\bec2\b|\bcognito\b|\blambda\b/i],
  ['gcp', /\bgcp\b|\bgoogle cloud\b|\bmetadata\.google/i],
  ['azure', /\bazure\b/i],
  ['kubernetes', /\bkubernetes\b|\bk8s\b|\bkubelet\b/i],
  ['docker', /\bdocker\b/i],
  ['redis', /\bredis\b/i],
  ['nginx', /\bnginx\b/i],
  ['apache', /\bapache\b/i],
  ['rails', /\brails\b|\bruby\b/i],
  ['django', /\bdjango\b/i],
  ['spring', /\bspring\b|\bactuator\b/i],
  ['nodejs', /\bnode\.?js\b|\bexpress\b|\bnpm\b/i],
  ['react', /\breact\b|\bnext\.?js\b/i],
  ['angular', /\bangular\b/i],
  ['php', /\bphp\b|\blaravel\b|\bwordpress\b|\bsymfony\b/i],
  ['wordpress', /\bwordpress\b|\bwp-/i],
  ['gitlab', /\bgitlab\b/i],
  ['github', /\bgithub\b/i],
  ['shopify', /\bshopify\b/i],
  ['jira', /\bjira\b|\bconfluence\b/i],
  ['pdf', /\bpdf\b|\bwkhtmltopdf\b|\bweasyprint\b|\bchrome headless\b/i],
  ['svg', /\bsvg\b/i],
  ['xml', /\bxml\b|\bxxe\b|\bsoap\b/i],
  ['postgres', /\bpostgres/i],
  ['mysql', /\bmysql\b/i],
  ['mongodb', /\bmongodb\b|\bnosql\b/i],
  ['webhook', /\bwebhook\b/i],
  ['mobile', /\bandroid\b|\bios\b|\bdeep ?link\b|\bwebview\b/i],
  ['electron', /\belectron\b/i],
  ['cdn', /\bcloudflare\b|\bcloudfront\b|\bfastly\b|\bakamai\b|\bvarnish\b/i],
];

function cleanStr(s, maxLen = 600) {
  return String(s || '')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function parseBountyUsd(raw) {
  const s = String(raw || '');
  const m = s.match(/\$\s*([0-9][0-9,]*)/);
  if (!m) return null;
  const n = Number(m[1].replace(/,/g, ''));
  return Number.isFinite(n) ? n : null;
}

function normalizeSeverity(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('critical')) return 'critical';
  if (s.includes('high')) return 'high';
  if (s.includes('medium')) return 'medium';
  if (s.includes('low')) return 'low';
  if (s.includes('info') || s.includes('n/a')) return 'info';
  return 'unknown';
}

function extractTechDeterministic(text) {
  const out = [];
  for (const [tag, re] of TECH_PATTERNS) {
    if (re.test(text)) out.push(tag);
  }
  return out.slice(0, 10);
}

function extractUrl(raw) {
  const m = String(raw || '').match(/https?:\/\/[^\s)>\]]+/);
  return m ? m[0].replace(/[.,;]+$/, '') : null;
}

function loadGeminiKey() {
  if (process.env.GEMINI_API_KEY) return process.env.GEMINI_API_KEY;
  const envPath = path.join(ROOT, '.env');
  if (fs.existsSync(envPath)) {
    const raw = fs.readFileSync(envPath, 'utf8');
    const m = raw.match(/^\s*GEMINI_API_KEY\s*=\s*(.+?)\s*$/m);
    if (m && m[1]) return m[1].replace(/^['"]|['"]$/g, '').trim();
  }
  return '';
}

function walkMdFiles(dir, prefix = '') {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkMdFiles(full, rel));
    else if (ent.isFile() && ent.name.toLowerCase().endsWith('.md')) out.push(rel);
  }
  return out;
}

function computeKbSha256(relFiles) {
  const h = crypto.createHash('sha256');
  for (const rel of relFiles) {
    h.update(rel);
    h.update('\0');
    // Line endings differ between Windows and Linux checkouts of the same commit.
    h.update(fs.readFileSync(path.join(KB_DIR, rel), 'utf8').replace(/\r\n/g, '\n'));
    h.update('\0');
  }
  return h.digest('hex').slice(0, 24);
}

// Parse rich accepted report files (10 category files + writeups-collection.md)
function parseRichAcceptedFile(relPath) {
  const lines = fs.readFileSync(path.join(KB_DIR, relPath), 'utf8').split(/\r?\n/);
  const reports = [];
  let currentH2 = '';
  let current = null;

  const flush = (endLine) => {
    if (!current) return;
    current.line_end = endLine;
    // Skip methodology/link blocks that lack real report metadata
    if (current.description || current.key_takeaway || current.source_url || current.program || current.severity !== 'unknown') {
      const text = `${current.title} ${current.vuln_type_raw} ${current.program} ${current.description} ${current.how_found} ${current.key_takeaway}`;
      current.tech = extractTechDeterministic(text);
      current.attack_ids = [...(FILE_DEFAULT_ATTACKS[relPath] || [])];
      current.hash = crypto.createHash('sha256').update(`${relPath}:${current.title}:${current.description}`).digest('hex').slice(0, 16);
      reports.push(current);
    }
    current = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i];
    if (/^##\s+/.test(line)) {
      flush(lineNo - 1);
      currentH2 = cleanStr(line.replace(/^##\s+/, ''), 160);
      continue;
    }
    const h3 = line.match(/^###\s+(\d+)\.\s+(.+)$/);
    if (h3) {
      flush(lineNo - 1);
      if (/methodology summary|reference resources/i.test(currentH2)) continue;
      const num = Number(h3[1]);
      current = {
        id: `${path.basename(relPath, '.md')}#${num}`,
        source_file: relPath,
        section: currentH2,
        line_start: lineNo,
        line_end: lineNo,
        title: cleanStr(h3[2], 240),
        severity: 'unknown',
        bounty_raw: '',
        bounty_usd: null,
        program: '',
        platform: '',
        vuln_type_raw: '',
        description: '',
        how_found: '',
        impact: '',
        key_takeaway: '',
        source_url: null,
        attack_ids: [],
        cwe: [],
        tech: [],
        surfaces: [],
        auth_state: 'unknown',
        chain_primitives: [],
      };
      continue;
    }
    if (/^###\s+/.test(line)) {
      flush(lineNo - 1);
      continue;
    }
    if (!current) continue;
    const field = line.match(/^\s*-\s+\*\*([^*]+?):?\*\*:?\s*(.+)$/);
    if (!field) continue;
    const key = field[1].trim().toLowerCase();
    const val = cleanStr(field[2], 900);
    if (key === 'severity' && current.severity === 'unknown') current.severity = normalizeSeverity(val);
    else if (key === 'bounty') { current.bounty_raw = val; current.bounty_usd = parseBountyUsd(val); }
    else if (key === 'program' || key === 'target') current.program = val.slice(0, 120);
    else if (key === 'platform') current.platform = val.slice(0, 80);
    else if (key === 'vulnerability type') current.vuln_type_raw = val.slice(0, 160);
    else if (key === 'description' || key === 'summary') current.description = val;
    else if (key === 'how it was found' || key === 'how found') current.how_found = val;
    else if (key === 'impact') current.impact = val;
    else if (key === 'key takeaway' || key === 'key technique') current.key_takeaway = val;
    else if (key === 'source') current.source_url = extractUrl(val);
  }
  flush(lines.length);
  return reports;
}

// Parse hackerone-top-reports.md (4,638 lines -> 4,454 deduplicated canonical records)
function parseHackerOneTopReports(relPath) {
  const lines = fs.readFileSync(path.join(KB_DIR, relPath), 'utf8').split(/\r?\n/);
  const byKey = new Map();
  let section = '';

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i];
    if (/^##\s+/.test(line)) {
      section = cleanStr(line.replace(/^##\s+/, ''), 120);
      continue;
    }
    const m = line.match(/^\d+\.\s+\[(.+)\]\((https?:\/\/[^)]+)\)\s+to\s+(.+?)\s+-\s+(.+)$/);
    if (!m) continue;
    const title = cleanStr(m[1], 240);
    const url = m[2].trim();
    const program = cleanStr(m[3], 100);
    const tail = m[4].trim();

    let bountyUsd = 0;
    let upvotes = 0;
    const mBountyFirst = tail.match(/^\$(\d+),\s*(\d+)\s+upvotes$/i);
    const mVotesFirst = tail.match(/^(\d+)\s+upvotes,\s*\$(\d+)$/i);
    if (mBountyFirst) {
      bountyUsd = Number(mBountyFirst[1]) || 0;
      upvotes = Number(mBountyFirst[2]) || 0;
    } else if (mVotesFirst) {
      upvotes = Number(mVotesFirst[1]) || 0;
      bountyUsd = Number(mVotesFirst[2]) || 0;
    }

    const idMatch = url.match(/\/reports\/(\d+)/);
    const key = idMatch ? `h1:${idMatch[1]}` : url;
    const attacks = H1_SECTION_TO_ATTACK[section] || [];
    const existing = byKey.get(key);
    if (existing) {
      if (section && !existing.sections.includes(section)) existing.sections.push(section);
      for (const a of attacks) if (!existing.attack_ids.includes(a)) existing.attack_ids.push(a);
      existing.bounty_usd = Math.max(existing.bounty_usd, bountyUsd);
      existing.upvotes = Math.max(existing.upvotes, upvotes);
      continue;
    }
    byKey.set(key, {
      id: key,
      title,
      url,
      program,
      bounty_usd: bountyUsd,
      upvotes,
      line_start: lineNo,
      sections: section ? [section] : [],
      attack_ids: [...attacks],
      tech: extractTechDeterministic(`${title} ${program}`),
    });
  }

  return [...byKey.values()].sort((a, b) => (b.bounty_usd - a.bounty_usd) || (b.upvotes - a.upvotes));
}

// Parse all 9 reports/rejected/*.md files into structured rejection/anti-pattern rules
const REJECTED_KIND_BY_FILE = {
  'common-rejections.md': 'rejection',
  'false-positives.md': 'false_positive',
  'informational-reports.md': 'informational',
  'severity-disputes.md': 'severity_downgrade',
  'best-practices-violations.md': 'best_practice',
  'duplicate-patterns.md': 'duplicate',
  'out-of-scope.md': 'out_of_scope',
  'self-xss.md': 'self_xss',
  'lessons-learned.md': 'lesson',
};

function parseRejectedFile(relPath) {
  const base = path.basename(relPath);
  const ruleKind = REJECTED_KIND_BY_FILE[base] || 'rejection';
  const lines = fs.readFileSync(path.join(KB_DIR, relPath), 'utf8').split(/\r?\n/);
  const rules = [];
  const usesH2Blocks = new Set(['common-rejections.md', 'false-positives.md', 'lessons-learned.md']).has(base);
  let current = null;

  const flush = (endLine) => {
    if (!current) return;
    current.line_end = endLine;
    const body = cleanStr(current._lines.join(' '), 1400);
    if (body.length >= 40) {
      const mWhy = body.match(/\*\*(?:Why it was (?:rejected|downgraded)|Why excluded|Why it is duplicated|Why it is not a vulnerability|What happened):\*\*\s*([^*]+)/i);
      const mDo = body.match(/\*\*(?:What the hunter should have done differently|How to avoid|When it IS (?:in scope|valid)|Actual vulnerability|What to do instead|Rule):\*\*\s*([^*]+)/i);
      const mLesson = body.match(/\*\*(?:Key lesson|The lesson|Rule):\*\*\s*([^*]+)/i);
      rules.push({
        id: `${path.basename(relPath, '.md')}#L${current.line_start}`,
        source_file: relPath,
        rule_kind: ruleKind,
        line_start: current.line_start,
        line_end: current.line_end,
        title: current.title,
        why_rejected: cleanStr(mWhy ? mWhy[1] : body.slice(0, 320), 400),
        what_to_do: cleanStr(mDo ? mDo[1] : '', 400),
        key_lesson: cleanStr(mLesson ? mLesson[1] : '', 320),
        tech: extractTechDeterministic(`${current.title} ${body}`),
        attack_ids: [],
        cwe: [],
        surfaces: [],
        hash: crypto.createHash('sha256').update(`${relPath}:${current.title}:${body.slice(0, 300)}`).digest('hex').slice(0, 16),
      });
    }
    current = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i];
    const matchBlock = usesH2Blocks
      ? line.match(/^##\s+(?:(?:\d+\.\s+|Lesson\s+\d+:\s+))(.+)$/i)
      : line.match(/^###\s+(?:\d+\.\s+)?(.+)$/);
    if (matchBlock) {
      flush(lineNo - 1);
      const title = cleanStr(matchBlock[1], 220);
      if (/^summary|^checklist|^quick reference/i.test(title)) continue;
      current = { title, line_start: lineNo, line_end: lineNo, _lines: [] };
      continue;
    }
    if (usesH2Blocks && /^##\s+/.test(line)) {
      flush(lineNo - 1);
      continue;
    }
    if (!usesH2Blocks && /^##\s+/.test(line)) {
      flush(lineNo - 1);
      continue;
    }
    if (current) current._lines.push(line);
  }
  flush(lines.length);
  return rules;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function callGeminiBatchTag(items, mode, apiKey) {
  const validList = [...VALID_ATTACK_IDS].join(', ');
  const prompt = [
    'You are tagging a bug bounty knowledge base for the open-source Ars0n Framework MCP server.',
    'STRICT RULES:',
    `- attack_ids MUST ONLY contain exact IDs from this canonical list (1 to 3 IDs): [${validList}].`,
    '- NEVER use em dashes or en dashes; use plain ASCII hyphens (-) or commas.',
    '- tech: 0 to 5 lowercase stack/product tags (e.g. graphql, oauth, jwt, rails, aws, react, pdf, webhook, saml, k8s, php, nodejs, wordpress, gitlab, shopify, mobile).',
    '- surfaces: 1 to 3 lowercase attack surface tags (e.g. api-endpoint, auth-flow, file-upload, password-reset, header, cookie, redirect, webhook, import-export, profile, search, billing, graphql, admin-panel, ssrf-fetcher).',
    '- cwe: 0 to 2 CWE IDs like "CWE-639" when clearly applicable.',
    mode === 'accepted'
      ? '- auth_state: one of "unauthenticated", "authenticated", "privileged", "multi-tenant", "unknown". chain_primitives: 0 to 2 short chain arrows like "open-redirect->oauth-token-theft". concise_takeaway: 1 crisp technical sentence.'
      : '- rejection_trigger: 1 crisp sentence explaining the exact false-positive or downgrade trap to check BEFORE submitting.',
    '',
    'Return ONLY a JSON object: { "items": [ { "id": "...", "attack_ids": [...], "cwe": [...], "tech": [...], "surfaces": [...], ' +
      (mode === 'accepted'
        ? '"auth_state": "...", "chain_primitives": [...], "concise_takeaway": "..."'
        : '"rejection_trigger": "..."') +
      ' } ] }',
    '',
    'INPUT ITEMS:',
    JSON.stringify(items),
  ].join('\n');

  const url = `${API_BASE}/${MODEL}:generateContent`;
  const payload = {
    contents: [{ role: 'user', parts: [{ text: prompt }] }],
    generationConfig: {
      temperature: 0.1,
      responseMimeType: 'application/json',
      maxOutputTokens: 12288,
    },
  };

  let lastErr = null;
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(90000),
      });
      if (res.ok) {
        const data = await res.json();
        const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
        const parsed = JSON.parse(text);
        return { items: Array.isArray(parsed?.items) ? parsed.items : [], usage: data?.usageMetadata || {} };
      }
      const retryable = res.status === 429 || res.status >= 500;
      const snippet = (await res.text().catch(() => '')).slice(0, 200);
      if (!retryable || attempt === 5) throw new Error(`gemini_http_${res.status}: ${snippet}`);
      await sleep(Math.min(2000 * (2 ** (attempt - 1)), 25000));
    } catch (err) {
      lastErr = err;
      if (attempt === 5) throw err;
      await sleep(Math.min(2000 * (2 ** (attempt - 1)), 15000));
    }
  }
  throw lastErr || new Error('gemini_batch_failed');
}

function sanitizeTaggedItem(raw, mode) {
  const attack_ids = Array.isArray(raw?.attack_ids)
    ? [...new Set(raw.attack_ids.map((x) => String(x || '').trim()).filter((x) => VALID_ATTACK_IDS.has(x)))].slice(0, 3)
    : [];
  const cwe = Array.isArray(raw?.cwe)
    ? [...new Set(raw.cwe.map((x) => String(x || '').toUpperCase().trim()).filter((x) => /^CWE-\d{1,5}$/.test(x)))].slice(0, 2)
    : [];
  const tech = Array.isArray(raw?.tech)
    ? [...new Set(raw.tech.map((x) => String(x || '').toLowerCase().trim().replace(/[^a-z0-9._+-]/g, '-')).filter((x) => x.length >= 2 && x.length <= 32))].slice(0, 6)
    : [];
  const surfaces = Array.isArray(raw?.surfaces)
    ? [...new Set(raw.surfaces.map((x) => String(x || '').toLowerCase().trim().replace(/[^a-z0-9-]/g, '-')).filter((x) => x.length >= 2 && x.length <= 40))].slice(0, 4)
    : [];
  if (mode === 'accepted') {
    const VALID_AUTH = new Set(['unauthenticated', 'authenticated', 'privileged', 'multi-tenant', 'unknown']);
    const auth_state = VALID_AUTH.has(raw?.auth_state) ? raw.auth_state : 'unknown';
    const chain_primitives = Array.isArray(raw?.chain_primitives)
      ? raw.chain_primitives.map((x) => cleanStr(x, 80)).filter(Boolean).slice(0, 3)
      : [];
    const concise_takeaway = cleanStr(raw?.concise_takeaway || '', 260);
    return { attack_ids, cwe, tech, surfaces, auth_state, chain_primitives, concise_takeaway };
  }
  return {
    attack_ids,
    cwe,
    tech,
    surfaces,
    rejection_trigger: cleanStr(raw?.rejection_trigger || '', 260),
  };
}

async function main() {
  const args = process.argv.slice(2);
  const doEnrich = args.includes('--enrich');
  const doCheck = args.includes('--check');
  const cacheArg = args.find((a) => a.startsWith('--cache='));
  const cachePath = cacheArg ? path.resolve(cacheArg.slice(8)) : path.join(os.tmpdir(), 'ars0n-kb-enrich-cache.json');

  const relFiles = walkMdFiles(KB_DIR);
  const kbSha256 = computeKbSha256(relFiles);

  if (doCheck) {
    if (!fs.existsSync(OUT_PATH)) {
      console.error(`[kb-index] MISSING ${OUT_PATH}`);
      process.exit(1);
    }
    const existing = JSON.parse(fs.readFileSync(OUT_PATH, 'utf8'));
    if (existing.kb_sha256 !== kbSha256) {
      console.error(`[kb-index] STALE: expected kb_sha256=${kbSha256}, got ${existing.kb_sha256}`);
      process.exit(1);
    }
    console.log(`[kb-index] OK (kb_sha256=${kbSha256}, accepted=${existing.accepted_reports?.length}, rejected=${existing.rejected_rules?.length}, h1=${existing.h1_index?.length})`);
    return;
  }

  const acceptedReports = [];
  let h1Index = [];
  const rejectedRules = [];

  for (const rel of relFiles) {
    if (rel === 'reports/accepted/hackerone-top-reports.md') {
      h1Index = parseHackerOneTopReports(rel);
    } else if (rel.startsWith('reports/accepted/')) {
      acceptedReports.push(...parseRichAcceptedFile(rel));
    } else if (rel.startsWith('reports/rejected/')) {
      rejectedRules.push(...parseRejectedFile(rel));
    }
  }

  console.log(`[kb-index] parsed deterministically: accepted=${acceptedReports.length}, rejected_rules=${rejectedRules.length}, h1_deduped=${h1Index.length}`);

  let cache = {};
  if (fs.existsSync(cachePath)) {
    try { cache = JSON.parse(fs.readFileSync(cachePath, 'utf8')); } catch { cache = {}; }
  }

  if (doEnrich) {
    const apiKey = loadGeminiKey();
    if (!apiKey) {
      console.error('[kb-index] ERROR: --enrich requires GEMINI_API_KEY in env or ../rs0n-io/dev/local/app.env');
      process.exit(1);
    }

    const runBatches = async (list, mode) => {
      const pending = list.filter((x) => !cache[x.hash]);
      console.log(`[kb-index] enriching ${mode}: pending=${pending.length}, cached=${list.length - pending.length}`);
      const BATCH = 25;
      const batches = [];
      for (let i = 0; i < pending.length; i += BATCH) batches.push(pending.slice(i, i + BATCH));

      let doneBatches = 0;
      let cursor = 0;
      let inTok = 0;
      let outTok = 0;

      async function worker() {
        while (cursor < batches.length) {
          const bIdx = cursor;
          cursor += 1;
          const slice = batches[bIdx];
          const compact = slice.map((item) => (
            mode === 'accepted'
              ? {
                  id: item.id,
                  title: item.title,
                  file: item.source_file,
                  vuln_type: item.vuln_type_raw,
                  program: item.program,
                  desc: item.description.slice(0, 320),
                  found: item.how_found.slice(0, 220),
                  takeaway: item.key_takeaway.slice(0, 220),
                }
              : {
                  id: item.id,
                  rule_kind: item.rule_kind,
                  title: item.title,
                  why: item.why_rejected.slice(0, 280),
                  do: item.what_to_do.slice(0, 220),
                  lesson: item.key_lesson.slice(0, 200),
                }
          ));
          const { items: tagged, usage } = await callGeminiBatchTag(compact, mode, apiKey);
          const byId = new Map(tagged.map((t) => [t.id, t]));
          for (const src of slice) {
            const rawTag = byId.get(src.id);
            if (rawTag) cache[src.hash] = sanitizeTaggedItem(rawTag, mode);
          }
          inTok += Number(usage.promptTokenCount) || 0;
          outTok += Number(usage.candidatesTokenCount) || 0;
          doneBatches += 1;
          fs.writeFileSync(cachePath, JSON.stringify(cache));
          if (doneBatches % 5 === 0 || doneBatches === batches.length) {
            console.log(`[kb-index] ${mode} batches ${doneBatches}/${batches.length} | tokens in=${inTok.toLocaleString()} out=${outTok.toLocaleString()}`);
          }
        }
      }

      await Promise.all(Array.from({ length: 4 }, () => worker()));
    };

    await runBatches(acceptedReports, 'accepted');
    await runBatches(rejectedRules, 'rejected');
  }

  // Merge cached Gemini tags into deterministic output
  const finalAccepted = acceptedReports.map((r) => {
    const tag = cache[r.hash] || {};
    const attack_ids = [...new Set([...(tag.attack_ids || []), ...r.attack_ids])].slice(0, 4);
    const tech = [...new Set([...(tag.tech || []), ...r.tech])].slice(0, 8);
    return {
      id: r.id,
      path: r.source_file,
      line: r.line_start,
      line_end: r.line_end,
      title: r.title,
      severity: r.severity,
      bounty_usd: r.bounty_usd,
      program: r.program,
      platform: r.platform,
      attack_ids,
      cwe: tag.cwe || [],
      tech,
      surfaces: tag.surfaces || [],
      auth_state: tag.auth_state || 'unknown',
      chain_primitives: tag.chain_primitives || [],
      takeaway: tag.concise_takeaway || r.key_takeaway.slice(0, 240) || r.description.slice(0, 240),
      source_url: r.source_url,
    };
  });

  const finalRejected = rejectedRules.map((r) => {
    const tag = cache[r.hash] || {};
    return {
      id: r.id,
      path: r.source_file,
      line: r.line_start,
      line_end: r.line_end,
      rule_kind: r.rule_kind,
      title: r.title,
      attack_ids: tag.attack_ids || [],
      cwe: tag.cwe || [],
      tech: [...new Set([...(tag.tech || []), ...r.tech])].slice(0, 8),
      surfaces: tag.surfaces || [],
      why_rejected: r.why_rejected.slice(0, 320),
      what_to_do: r.what_to_do.slice(0, 320),
      trigger: tag.rejection_trigger || r.key_lesson || r.why_rejected.slice(0, 240),
    };
  });

  const finalH1 = h1Index.map((h) => ({
    id: h.id,
    line: h.line_start,
    title: h.title,
    url: h.url,
    program: h.program,
    bounty_usd: h.bounty_usd,
    upvotes: h.upvotes,
    attack_ids: h.attack_ids,
    tech: h.tech,
  }));

  const payload = {
    generated_by: 'scripts/gen-knowledge-index.mjs',
    enriched_model: doEnrich || Object.keys(cache).length > 0 ? MODEL : null,
    kb_sha256: kbSha256,
    counts: {
      accepted_reports: finalAccepted.length,
      rejected_rules: finalRejected.length,
      h1_index: finalH1.length,
      enriched_entries: Object.keys(cache).length,
    },
    accepted_reports: finalAccepted,
    rejected_rules: finalRejected,
    h1_index: finalH1,
  };

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, JSON.stringify(payload));
  const kbSize = (fs.statSync(OUT_PATH).size / 1024).toFixed(1);
  console.log(`[kb-index] wrote ${OUT_PATH} (${kbSize} KB) -> accepted=${finalAccepted.length}, rejected=${finalRejected.length}, h1=${finalH1.length}, enriched=${Object.keys(cache).length}`);
}

main().catch((err) => {
  console.error('[kb-index] fatal:', err.message);
  process.exit(1);
});
