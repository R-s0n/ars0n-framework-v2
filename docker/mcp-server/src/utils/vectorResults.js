const { clampLimit } = require('./truncate');
const { clip } = require('./clip');
const { isFull, dropEmpty } = require('./detail');

// What a caller gets back from the results of one attack tool.
//
// The API answer carries everything the UI needs: for three dalfox findings that was 69,000
// characters, most of it the same explanation repeated per finding, the control run and one row per
// command. The default here is one short row per finding, the explanation once per kind, and counts
// for the rest. detail:"full" and finding_id return the stored rows.
const VALUE_CHARS = 300;

const FINDING_FIELDS = ['id', 'vector_id', 'kind', 'kind_label', 'severity', 'confidence', 'insertion_point',
  'param', 'payload', 'method', 'url', 'evidence', 'detection_method', 'inject_type', 'triage',
  'raw_request_origin', 'raw_response_origin'];

function compactFinding(finding) {
  const row = {};
  for (const field of FINDING_FIELDS) {
    row[field] = typeof finding[field] === 'string' ? clip(finding[field], VALUE_CHARS) : finding[field];
  }
  if (row.kind_label === row.kind) delete row.kind_label;
  return dropEmpty(row);
}

// The text about a finding depends on its kind and, for the severity, on where it was injected. The
// first finding of a kind carries it for the others.
function explainKinds(findings, full) {
  const kinds = {};
  for (const { kind, explain } of findings) {
    if (!explain || kinds[kind]) continue;
    const { validation_steps: steps, references, ...claims } = explain;
    const text = dropEmpty(full ? { ...claims, validation_steps: steps, references } : claims);
    if (Object.keys(text).length > 0) kinds[kind] = text;
  }
  return Object.keys(kinds).length > 0 ? kinds : undefined;
}

// Some scanners write the same sentences on every finding of a kind. Said once, 18 rows of "no cache
// here" take a third of the room.
const REPEATED_FIELDS = ['kind_label', 'confidence', 'evidence', 'detection_method',
  'raw_request_origin', 'raw_response_origin'];

function takeOutRepeated(rows) {
  const same = {};
  const kinds = [...new Set(rows.map((r) => r.kind))];
  for (const kind of kinds) {
    const group = rows.filter((r) => r.kind === kind);
    if (group.length < 3) continue;
    for (const field of REPEATED_FIELDS) {
      const value = group[0][field];
      if (value === undefined || !group.every((r) => r[field] === value)) continue;
      same[kind] = { ...same[kind], [field]: value };
      for (const row of group) delete row[field];
    }
  }
  return Object.keys(same).length > 0 ? same : undefined;
}

function countBy(rows, keyOf) {
  const counts = {};
  for (const row of rows) {
    const key = keyOf(row) || 'unknown';
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

// Vectors that were not tested, grouped by why. One example each shows what kind of vector it was.
function groupByReason(rows) {
  const groups = new Map();
  for (const row of rows) {
    const key = `${row.insertion_point}|${row.reason}`;
    if (!groups.has(key)) {
      groups.set(key, {
        count: 0,
        insertion_point: row.insertion_point || undefined,
        reason: row.reason,
        example: `${row.method || ''} ${row.target_url || `${row.domain || ''}${row.path || ''}`}`.trim(),
      });
    }
    groups.get(key).count += 1;
  }
  return [...groups.values()].sort((a, b) => b.count - a.count);
}

function summarise(rows, limit, full, summary) {
  const list = rows || [];
  if (full) return { total: list.length, truncated: list.length > limit, rows: list.slice(0, limit) };
  return list.length === 0 ? { total: 0 } : { total: list.length, ...summary(list) };
}

function withoutExplain({ explain: _, ...finding }) {
  return finding;
}

function shapeResults(data, params, tool) {
  const findings = data.findings || [];
  const skipped = data.skipped || [];
  const full = isFull(params);

  if (params.finding_id) {
    const finding = [...findings, ...(data.canary?.findings || [])].find((f) => f.id === params.finding_id);
    return finding ? { finding } : {
      error: `The latest ${tool} run has no finding with that id. Call results without finding_id to list them.`,
    };
  }

  const limit = clampLimit(params.max_results);
  const offset = Math.max(0, Math.trunc(params.offset || 0));
  const page = findings.slice(offset, offset + limit);
  const rows = full ? page.map(withoutExplain) : page.map(compactFinding);
  const { findings: canaryHits, ...canary } = data.canary || {};
  return {
    scan_id: data.scan_id,
    scan: data.scan,
    findings_total: findings.length,
    findings_truncated: findings.length > offset + limit,
    same_for_all_of_kind: full ? undefined : takeOutRepeated(rows),
    findings: rows,
    explain_by_kind: explainKinds(page, full),
    skipped: summarise(skipped, limit, full, (rows) => ({ by_reason: groupByReason(rows).slice(0, limit) })),
    untested: summarise(data.untested, limit, full, (rows) => ({ by_reason: groupByReason(rows).slice(0, limit) })),
    traces: summarise(data.traces, limit, full, (rows) => ({
      by_exit: countBy(rows, (t) => (t.timed_out ? 'timed out' : t.exit_detail)),
      output_removed: rows.filter((t) => t.stdout_pruned).length || undefined,
    })),
    rate_observations: summarise(data.rate_observations, limit, full, (rows) => ({
      by_verdict: countBy(rows, (o) => o.verdict),
    })),
    canary: data.canary ? { ...canary, findings: full ? canaryHits : undefined } : undefined,
    more: !full && page.length > 0
      ? 'Values are cut at 300 characters. results with finding_id returns one finding with its request, '
        + 'response and reproduction steps; detail "full" returns every row.'
      : undefined,
    // No run at all and a run that found nothing look the same in the lists above.
    note: noteFor(data, skipped, tool),
  };
}

function noteFor(data, skipped, tool) {
  if (!data.scan) return `${tool} has not run on this target yet, so this is not a clean result.`;
  if (data.scan.verdict === 'nothing_tested') {
    return `This ${tool} run tested nothing, so zero findings is not a clean result. ${data.scan.verdict_reason || ''}`.trim();
  }
  if (skipped.length > 0) {
    return `${skipped.length} attack vectors were never sent to ${tool}. They are unknown, not clean. `
      + 'skipped says why.';
  }
  return undefined;
}

module.exports = { shapeResults };
