const { z } = require('zod');
const { apiGet } = require('../api');

// In-app Ars0n Framework documentation tools: search_docs and read_docs.
// Built like search_knowledge_base and read_knowledge_file through the Go API with the
// same line/character ceilings so an agent can look up how the app works without risking
// runaway context expansion.

const LINE_DEFAULT = 200;
const LINE_MAX = 1000;
const CHAR_CEILING = 20000;
const SEARCH_DEFAULT = 25;
const SEARCH_MAX = 100;
const SEARCH_TOTAL_BUDGET = 24000;
const SEARCH_LINE_MAX = 400;

const searchDocsSchema = z.object({
  query: z.string().min(1).describe(
    'Case-insensitive keywords or error message text to search across the Ars0n Framework app ' +
    'documentation (install, workflows, tools, settings, API, troubleshooting, and lessons). ' +
    'These docs explain the app itself; use search_knowledge_base for bug bounty hunting methodology ' +
    'and disclosed reports.'
  ),
  section: z.string().optional().describe(
    'Optional section id or name to narrow results (for example: start-here, workflows, guides, ' +
    'tools, ai-assistants, api, run-and-manage, reference, security-and-privacy, fix-a-problem).'
  ),
  max: z.number().int().optional().describe(
    `Maximum hits to return, default ${SEARCH_DEFAULT}, hard cap ${SEARCH_MAX}.`
  ),
});

const readDocsSchema = z.object({
  path: z.string().min(1).describe(
    'Page path as returned by search_docs or listed in /docs, e.g. "run/update-the-framework", ' +
    '"tools/katana", or "workflows/wildcard/subdomain-scraping". Relative path with no leading slash ' +
    'and no ".." segment. These docs explain the app; use read_knowledge_file for hunting methodology.'
  ),
  offset: z.number().int().optional().describe(
    'First line to return (1-based, default 1). Matches line_number reported by search_docs.'
  ),
  limit: z.number().int().optional().describe(
    `Maximum lines to return, default ${LINE_DEFAULT}, capped at ${LINE_MAX}. A hard ${CHAR_CEILING}-character ` +
    'ceiling also applies on every read; use next_offset to continue.'
  ),
});

function trimLine(s, maxLen) {
  const str = String(s || '');
  return str.length <= maxLen ? str : `${str.slice(0, maxLen - 3)}...`;
}

async function searchDocs({ query, section, max } = {}) {
  const q = String(query || '').trim();
  if (!q) {
    return { error: 'missing_query', message: 'Provide a non-empty query string.' };
  }
  const lim = Math.min(Math.max(Number(max) || SEARCH_DEFAULT, 1), SEARCH_MAX);
  const params = new URLSearchParams({ q, max: String(lim) });
  if (section && String(section).trim()) {
    params.set('section', String(section).trim());
  }

  const data = await apiGet(`/docs/search?${params.toString()}`);
  const rawHits = Array.isArray(data?.hits) ? data.hits : [];

  const hits = [];
  let used = 0;
  let budgetClipped = false;
  for (const h of rawHits) {
    const entry = {
      path: h.path,
      title: h.title,
      section: h.section,
      type: h.type,
      heading: h.heading || '',
      line_number: h.line_number,
      line: trimLine(h.line, SEARCH_LINE_MAX),
      score: h.score,
    };
    const cost = JSON.stringify(entry).length;
    if (hits.length > 0 && used + cost > SEARCH_TOTAL_BUDGET) {
      budgetClipped = true;
      break;
    }
    used += cost;
    hits.push(entry);
  }

  return {
    query: q,
    returned: hits.length,
    total_matches: data?.total_matches ?? hits.length,
    budget_clipped: budgetClipped,
    hits,
    note:
      'These hits come from the Ars0n Framework app documentation (install, workflows, tools, settings, API, ' +
      'and troubleshooting). Pass path and line_number as offset to read_docs for full context. ' +
      'For hunting methodology and disclosed reports, use search_knowledge_base.',
  };
}

async function readDocs({ path: docPath, offset, limit } = {}) {
  const clean = String(docPath || '').trim().replace(/^\/+/, '').replace(/\.md$/i, '');
  if (!clean || clean.includes('..') || clean.includes('\\')) {
    return { error: 'invalid_path', message: 'Provide a relative doc path such as "tools/katana".' };
  }
  const off = Math.max(1, Number.isFinite(Number(offset)) ? Math.floor(Number(offset)) : 1);
  const lim = Math.min(Math.max(Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : LINE_DEFAULT, 1), LINE_MAX);
  const params = new URLSearchParams({
    path: clean,
    offset: String(off),
    limit: String(lim),
  });

  const data = await apiGet(`/docs/file?${params.toString()}`);
  let content = String(data?.content || '');
  let truncated = Boolean(data?.truncated);
  if (content.length > CHAR_CEILING) {
    content = content.slice(0, CHAR_CEILING);
    truncated = true;
  }

  const out = {
    path: data?.path || clean,
    title: data?.title || '',
    type: data?.type || '',
    summary: data?.summary || '',
    section: data?.section || '',
    offset: data?.offset ?? off,
    returned_lines: data?.returned_lines ?? content.split('\n').length,
    total_lines: data?.total_lines ?? 0,
    truncated,
    content,
  };
  if (data?.next_offset) {
    out.next_offset = data.next_offset;
  }
  return out;
}

module.exports = {
  searchDocsSchema,
  searchDocs,
  readDocsSchema,
  readDocs,
  CHAR_CEILING,
  LINE_DEFAULT,
  LINE_MAX,
};
