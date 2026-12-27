const { query } = require('../db');

// Nuclei runs that can hold findings. A stopped run keeps what it had found, so counting only the
// successful ones reported "zero findings" on a target whose findings were in the database.
const HOLDS_FINDINGS = "status IN ('success', 'cancelled') AND result IS NOT NULL AND result <> ''";

const PARTIAL_NOTE = 'Some of these findings come from a run that was stopped early. Templates it had not '
  + 'reached were never tried, so what is missing here is unknown, not clean.';

// Every readable run of one target, newest first, with its findings parsed.
async function readNucleiRuns(targetId, limit) {
  const res = await query(
    `SELECT scan_id, status, result, created_at FROM nuclei_scans
      WHERE scope_target_id = $1 AND ${HOLDS_FINDINGS}
      ORDER BY created_at DESC${limit ? ` LIMIT ${parseInt(limit, 10)}` : ''}`, [targetId]);
  return res.rows.map((row) => {
    let findings = [];
    let unreadable = false;
    try {
      const parsed = JSON.parse(row.result);
      if (Array.isArray(parsed)) findings = parsed;
    } catch {
      unreadable = true;
    }
    return {
      scan_id: row.scan_id,
      status: row.status,
      created_at: row.created_at,
      partial: row.status === 'cancelled',
      unreadable,
      findings,
    };
  });
}

// What a reader has to know about the runs behind a finding count, and nothing when they are all
// complete and readable.
function describeRuns(runs) {
  const partial = runs.filter((r) => r.partial).length;
  const unreadable = runs.filter((r) => r.unreadable).length;
  return {
    partial: partial > 0 || undefined,
    stopped_runs: partial || undefined,
    unreadable_runs: unreadable || undefined,
    note: partial > 0 ? PARTIAL_NOTE : undefined,
  };
}

// Says why there are no runs to read: Nuclei never ran here, or none of its runs got to an answer.
async function explainNoRuns(targetId) {
  const res = await query(
    'SELECT status, COUNT(*) AS count FROM nuclei_scans WHERE scope_target_id = $1 GROUP BY status', [targetId]);
  if (!res.rows.length) return 'Nuclei has not run on this target yet, so this is not a clean result.';
  const seen = res.rows.map((r) => `${r.count} ${r.status}`).join(', ');
  return `No Nuclei run of this target has stored a result yet (${seen}), so this is not a clean result.`;
}

module.exports = { HOLDS_FINDINGS, readNucleiRuns, describeRuns, explainNoRuns };
