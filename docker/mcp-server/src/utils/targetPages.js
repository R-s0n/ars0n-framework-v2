const { query } = require('../db');
const { notApplicable } = require('./scopeStores');

// Where the pages of a target are stored. The Wildcard and Company workflows write target_urls; the
// URL workflow writes consolidated_url_endpoints and never a row in target_urls. A finder that reads
// only one of them answers "nothing found" for every target of the other kind.
const CORPORA = {
  target_urls: {
    columns: 'url, status_code, title, technologies, roi_score',
    live: '',
    text: ['url', 'title'],
    order: 'roi_score DESC NULLS LAST, url',
    status: (lo, hi) => `status_code BETWEEN ${lo} AND ${hi}`,
    noStatus: 'status_code IS NULL',
  },
  consolidated_url_endpoints: {
    columns: 'url, method, status_codes, validation_status, content_class',
    live: ' AND deleted_at IS NULL',
    text: ['url'],
    order: 'url',
    // One endpoint can have answered with several codes, so the column is a JSON array.
    status: (lo, hi) => 'EXISTS (SELECT 1 FROM jsonb_array_elements_text('
      + "CASE WHEN jsonb_typeof(status_codes) = 'array' THEN status_codes ELSE '[]'::jsonb END) AS code "
      + `WHERE code ~ '^[0-9]+$' AND code::int BETWEEN ${lo} AND ${hi})`,
    noStatus: "(status_codes IS NULL OR status_codes = '[]'::jsonb)",
  },
};

// Opens the pages of one target, or returns null when there is no such target.
async function openPages(targetId) {
  const res = await query('SELECT type FROM scope_targets WHERE id = $1', [targetId]);
  if (!res.rows.length) return null;
  const type = res.rows[0].type;
  const table = type === 'URL' ? 'consolidated_url_endpoints' : 'target_urls';
  const corpus = CORPORA[table];

  function where({ words, statuses, extra, extraValues = [] } = {}) {
    const values = [targetId];
    let sql = `scope_target_id = $1${corpus.live}`;
    if (words) {
      values.push(words.map((w) => `%${w}%`));
      sql += ` AND (${corpus.text.map((c) => `${c} ILIKE ANY($2::text[])`).join(' OR ')})`;
    }
    if (statuses) sql += ` AND (${statuses.map(([lo, hi]) => corpus.status(lo, hi)).join(' OR ')})`;
    if (extra) {
      sql += ` AND ${extra(values.length + 1)}`;
      values.push(...extraValues);
    }
    return { sql, values };
  }

  async function count(filter) {
    const w = where(filter);
    const found = await query(`SELECT COUNT(*) AS count FROM ${table} WHERE ${w.sql}`, w.values);
    return parseInt(found.rows[0]?.count || '0', 10);
  }

  return {
    type,
    table,
    isUrl: type === 'URL',
    count,
    countWithoutStatus: () => count({ extra: () => corpus.noStatus }),

    // Pages that match every given filter. words match any of them in the URL (or title), statuses
    // are [low, high] ranges, and total is only counted when the page does not hold every match.
    async find(filter, limit, { columns = corpus.columns, order = corpus.order } = {}) {
      const w = where(filter);
      const found = await query(
        `SELECT ${columns} FROM ${table} WHERE ${w.sql} ORDER BY ${order} LIMIT ${limit + 1}`, w.values);
      const truncated = found.rows.length > limit;
      const rows = found.rows.slice(0, limit);
      return { rows, truncated, total: truncated ? await count(filter) : rows.length };
    },

    // What to say about an empty answer: there was nothing to search, or nothing matched.
    async explainEmpty(what) {
      const all = await count();
      return all === 0
        ? `${table} holds no rows for this ${type} target, so nothing was searched. Run the discovery phase first.`
        : `None of the ${all} rows in ${table} matched ${what}.`;
    },

    // For what only the httpx and metadata steps record: ROI scores, certificates, technologies.
    notRecorded: (what) => ({
      ...notApplicable('target_urls', type),
      reason: `${what} come from the httpx and metadata steps, which do not run for a ${type} target. `
        + 'This says nothing about the target itself.',
    }),
  };
}

const NO_TARGET = { error: 'Target not found' };

module.exports = { openPages, NO_TARGET };
